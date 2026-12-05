package mitm

import (
	"bufio"
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"reflect"
	"sort"
	"strings"
	"sync"
	"unsafe"
)

// ClientHello fingerprinting.
//
// JA3 (Salesforce) raw field order, comma-separated groups, hyphen-separated
// decimals inside a group, GREASE values (0x?a?a) removed:
//
//	SSLVersion,CipherSuites,Extensions,EllipticCurves,PointFormats
//
// The fingerprint is the lowercase hex MD5 of that string. SSLVersion is the
// ClientHello legacy_version, not the record-layer version. Extension,
// curve, and point-format order is the order they appear on the wire.
//
// JA4 (FoxIO, https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md)
// field order:
//
//	{protocol}{version}{sni}{cipher_count}{extension_count}{alpn}
//	_{sha256(sorted cipher hex)[:12]}
//	_{sha256(sorted extension hex without SNI/ALPN + "_" + signature algorithms)[:12]}
//
// protocol is "t" for TLS over TCP and "q" for QUIC.
// version is the highest non-GREASE supported_versions value when that
// extension exists, otherwise the record-layer protocol version. The
// handshake legacy_version is ignored for JA4.
// sni is "d" when extension 0x0000 is present and "i" otherwise.
// cipher_count ignores GREASE. extension_count ignores GREASE and includes
// SNI (0x0000) and ALPN (0x0010); those two are removed only from the hash.
// alpn is the first and last ASCII alphanumeric characters of the first ALPN
// value, or the first and last hex characters when an endpoint byte is not
// alphanumeric, or "00" when ALPN is absent.
// Signature algorithms stay in wire order. An empty cipher or extension list
// hashes as 000000000000 instead of the hash of an empty string.

const maxClientHelloCaptureBytes = 64 * 1024

var clientHelloFingerprints sync.Map

type clientHelloFingerprint struct {
	JA3Fingerprint string
	JA3Raw         string
	JA4Fingerprint string
}

type parsedClientHello struct {
	recordVersion       uint16
	legacyVersion       uint16
	ciphers             []uint16
	extensionTypes      []uint16
	groups              []uint16
	pointFormats        []uint8
	signatureAlgorithms []uint16
	supportedVersions   []uint16
	firstALPN           []byte
	hasSNI              bool
	hasALPN             bool
}

type tlsCursor struct {
	b []byte
	i int
}

func (r *tlsCursor) remaining() int {
	return len(r.b) - r.i
}

func (r *tlsCursor) u8() (byte, bool) {
	if r.remaining() < 1 {
		return 0, false
	}
	value := r.b[r.i]
	r.i++
	return value, true
}

func (r *tlsCursor) u16() (uint16, bool) {
	if r.remaining() < 2 {
		return 0, false
	}
	value := binary.BigEndian.Uint16(r.b[r.i:])
	r.i += 2
	return value, true
}

func (r *tlsCursor) u24() (int, bool) {
	if r.remaining() < 3 {
		return 0, false
	}
	value := int(r.b[r.i])<<16 | int(r.b[r.i+1])<<8 | int(r.b[r.i+2])
	r.i += 3
	return value, true
}

func (r *tlsCursor) skip(n int) bool {
	if n < 0 || r.remaining() < n {
		return false
	}
	r.i += n
	return true
}

func (r *tlsCursor) take(n int) ([]byte, bool) {
	if n < 0 || r.remaining() < n {
		return nil, false
	}
	value := r.b[r.i : r.i+n]
	r.i += n
	return value, true
}

func isGREASEUint16(value uint16) bool {
	return value&0x0f0f == 0x0a0a && byte(value) == byte(value>>8)
}

func parseClientHelloRecord(record []byte) (*parsedClientHello, error) {
	if len(record) < 5 {
		return nil, fmt.Errorf("short tls record")
	}
	if record[0] != 22 {
		return nil, fmt.Errorf("not a handshake record")
	}
	recordVersion := binary.BigEndian.Uint16(record[1:3])
	recordLen := int(binary.BigEndian.Uint16(record[3:5]))
	if recordLen <= 0 || 5+recordLen > len(record) {
		return nil, fmt.Errorf("truncated tls record")
	}
	body := tlsCursor{b: record[5 : 5+recordLen]}
	msgType, ok := body.u8()
	if !ok || msgType != 1 {
		return nil, fmt.Errorf("not a client hello")
	}
	helloLen, ok := body.u24()
	if !ok || body.remaining() < helloLen {
		return nil, fmt.Errorf("truncated client hello")
	}
	helloBytes, ok := body.take(helloLen)
	if !ok {
		return nil, fmt.Errorf("truncated client hello")
	}
	hello := tlsCursor{b: helloBytes}
	legacy, ok := hello.u16()
	if !ok || !hello.skip(32) {
		return nil, fmt.Errorf("short client hello prefix")
	}
	sessionLen, ok := hello.u8()
	if !ok || !hello.skip(int(sessionLen)) {
		return nil, fmt.Errorf("short session id")
	}
	cipherLen, ok := hello.u16()
	if !ok || cipherLen%2 != 0 {
		return nil, fmt.Errorf("invalid cipher suite list")
	}
	cipherBytes, ok := hello.take(int(cipherLen))
	if !ok {
		return nil, fmt.Errorf("short cipher suite list")
	}
	ciphers := make([]uint16, 0, len(cipherBytes)/2)
	for offset := 0; offset < len(cipherBytes); offset += 2 {
		ciphers = append(ciphers, binary.BigEndian.Uint16(cipherBytes[offset:]))
	}
	compressionLen, ok := hello.u8()
	if !ok || !hello.skip(int(compressionLen)) {
		return nil, fmt.Errorf("short compression methods")
	}
	parsed := &parsedClientHello{
		recordVersion: recordVersion,
		legacyVersion: legacy,
		ciphers:       ciphers,
	}
	if hello.remaining() == 0 {
		return parsed, nil
	}
	extLen, ok := hello.u16()
	if !ok {
		return nil, fmt.Errorf("short extensions")
	}
	extBytes, ok := hello.take(int(extLen))
	if !ok {
		return nil, fmt.Errorf("truncated extensions")
	}
	if err := parseClientHelloExtensions(parsed, extBytes); err != nil {
		return nil, err
	}
	return parsed, nil
}

func parseClientHelloExtensions(hello *parsedClientHello, raw []byte) error {
	cursor := tlsCursor{b: raw}
	for cursor.remaining() > 0 {
		extType, ok := cursor.u16()
		if !ok {
			return fmt.Errorf("truncated extension header")
		}
		extLen, ok := cursor.u16()
		if !ok {
			return fmt.Errorf("truncated extension length")
		}
		payload, ok := cursor.take(int(extLen))
		if !ok {
			return fmt.Errorf("truncated extension %d", extType)
		}
		hello.extensionTypes = append(hello.extensionTypes, extType)
		switch extType {
		case 0:
			hello.hasSNI = true
		case 10:
			groups, err := parseUint16List(payload, true)
			if err != nil {
				return fmt.Errorf("supported groups: %w", err)
			}
			hello.groups = groups
		case 11:
			formats, err := parseUint8List(payload)
			if err != nil {
				return fmt.Errorf("ec point formats: %w", err)
			}
			hello.pointFormats = formats
		case 13:
			algorithms, err := parseUint16List(payload, true)
			if err != nil {
				return fmt.Errorf("signature algorithms: %w", err)
			}
			hello.signatureAlgorithms = algorithms
		case 16:
			alpn, err := parseALPNList(payload)
			if err != nil {
				return fmt.Errorf("alpn: %w", err)
			}
			hello.hasALPN = true
			if len(alpn) > 0 {
				hello.firstALPN = alpn[0]
			}
		case 43:
			versions, err := parseSupportedVersions(payload)
			if err != nil {
				return fmt.Errorf("supported versions: %w", err)
			}
			hello.supportedVersions = versions
		}
	}
	return nil
}

func parseUint16List(payload []byte, lengthIsUint16 bool) ([]uint16, error) {
	cursor := tlsCursor{b: payload}
	var listLen int
	if lengthIsUint16 {
		value, ok := cursor.u16()
		if !ok || value%2 != 0 {
			return nil, fmt.Errorf("invalid uint16 list")
		}
		listLen = int(value)
	}
	raw, ok := cursor.take(listLen)
	if !ok || cursor.remaining() != 0 {
		return nil, fmt.Errorf("truncated uint16 list")
	}
	values := make([]uint16, 0, len(raw)/2)
	for offset := 0; offset < len(raw); offset += 2 {
		values = append(values, binary.BigEndian.Uint16(raw[offset:]))
	}
	return values, nil
}

func parseUint8List(payload []byte) ([]uint8, error) {
	cursor := tlsCursor{b: payload}
	listLen, ok := cursor.u8()
	if !ok {
		return nil, fmt.Errorf("invalid uint8 list")
	}
	raw, ok := cursor.take(int(listLen))
	if !ok || cursor.remaining() != 0 {
		return nil, fmt.Errorf("truncated uint8 list")
	}
	values := make([]uint8, len(raw))
	copy(values, raw)
	return values, nil
}

func parseSupportedVersions(payload []byte) ([]uint16, error) {
	cursor := tlsCursor{b: payload}
	listLen, ok := cursor.u8()
	if !ok || listLen%2 != 0 {
		return nil, fmt.Errorf("invalid supported versions")
	}
	raw, ok := cursor.take(int(listLen))
	if !ok || cursor.remaining() != 0 {
		return nil, fmt.Errorf("truncated supported versions")
	}
	values := make([]uint16, 0, len(raw)/2)
	for offset := 0; offset < len(raw); offset += 2 {
		values = append(values, binary.BigEndian.Uint16(raw[offset:]))
	}
	return values, nil
}

func parseALPNList(payload []byte) ([][]byte, error) {
	cursor := tlsCursor{b: payload}
	listLen, ok := cursor.u16()
	if !ok {
		return nil, fmt.Errorf("invalid alpn list")
	}
	raw, ok := cursor.take(int(listLen))
	if !ok || cursor.remaining() != 0 {
		return nil, fmt.Errorf("truncated alpn list")
	}
	names := tlsCursor{b: raw}
	var values [][]byte
	for names.remaining() > 0 {
		nameLen, ok := names.u8()
		if !ok {
			return nil, fmt.Errorf("truncated alpn name")
		}
		name, ok := names.take(int(nameLen))
		if !ok {
			return nil, fmt.Errorf("truncated alpn name")
		}
		copied := make([]byte, len(name))
		copy(copied, name)
		values = append(values, copied)
	}
	return values, nil
}

func fingerprintClientHello(hello *parsedClientHello) clientHelloFingerprint {
	raw := buildJA3Raw(hello)
	sum := md5.Sum([]byte(raw))
	return clientHelloFingerprint{
		JA3Fingerprint: hex.EncodeToString(sum[:]),
		JA3Raw:         raw,
		JA4Fingerprint: buildJA4(hello, false),
	}
}

func buildJA3Raw(hello *parsedClientHello) string {
	ciphers := joinDecimals(filterGREASE(hello.ciphers))
	extensions := joinDecimals(filterGREASE(hello.extensionTypes))
	curves := joinDecimals(filterGREASE(hello.groups))
	points := make([]uint16, 0, len(hello.pointFormats))
	for _, format := range hello.pointFormats {
		points = append(points, uint16(format))
	}
	return fmt.Sprintf(
		"%d,%s,%s,%s,%s",
		hello.legacyVersion,
		ciphers,
		extensions,
		curves,
		joinDecimals(points),
	)
}

func filterGREASE(values []uint16) []uint16 {
	filtered := make([]uint16, 0, len(values))
	for _, value := range values {
		if isGREASEUint16(value) {
			continue
		}
		filtered = append(filtered, value)
	}
	return filtered
}

func joinDecimals(values []uint16) string {
	if len(values) == 0 {
		return ""
	}
	parts := make([]string, len(values))
	for i, value := range values {
		parts[i] = fmt.Sprintf("%d", value)
	}
	return strings.Join(parts, "-")
}

func buildJA4(hello *parsedClientHello, quic bool) string {
	protocol := "t"
	if quic {
		protocol = "q"
	}
	sni := "i"
	if hello.hasSNI {
		sni = "d"
	}
	alpn := "00"
	if hello.hasALPN {
		alpn = ja4ALPN(hello.firstALPN)
	}
	prefix := fmt.Sprintf(
		"%s%s%s%02d%02d%s",
		protocol,
		ja4Version(hello),
		sni,
		boundedCount(len(filterGREASE(hello.ciphers))),
		boundedCount(len(filterGREASE(hello.extensionTypes))),
		alpn,
	)
	return prefix + "_" + ja4CipherHash(hello.ciphers) + "_" + ja4ExtensionHash(hello)
}

func boundedCount(count int) int {
	if count < 0 {
		return 0
	}
	if count > 99 {
		return 99
	}
	return count
}

func ja4Version(hello *parsedClientHello) string {
	version := hello.recordVersion
	if len(hello.supportedVersions) > 0 {
		found := false
		var best uint16
		for _, candidate := range hello.supportedVersions {
			if isGREASEUint16(candidate) {
				continue
			}
			if !found || candidate > best {
				best = candidate
				found = true
			}
		}
		if found {
			version = best
		}
	}
	switch version {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	case 0x0002:
		return "s2"
	case 0xfeff:
		return "d1"
	case 0xfefd:
		return "d2"
	case 0xfefc:
		return "d3"
	default:
		return "00"
	}
}

func ja4ALPN(value []byte) string {
	if len(value) == 0 {
		return "00"
	}
	if !isASCIIAlnum(value[0]) || !isASCIIAlnum(value[len(value)-1]) {
		encoded := hex.EncodeToString(value)
		if encoded == "" {
			return "00"
		}
		if len(encoded) == 1 {
			return encoded + encoded
		}
		return encoded[:1] + encoded[len(encoded)-1:]
	}
	var first, last byte
	seen := false
	for _, b := range value {
		if !isASCIIAlnum(b) {
			continue
		}
		if !seen {
			first = b
			seen = true
		}
		last = b
	}
	if !seen {
		return "00"
	}
	return string([]byte{first, last})
}

func isASCIIAlnum(value byte) bool {
	return (value >= '0' && value <= '9') ||
		(value >= 'A' && value <= 'Z') ||
		(value >= 'a' && value <= 'z')
}

func ja4CipherHash(ciphers []uint16) string {
	parts := hexParts(ciphers, func(uint16) bool { return false })
	if len(parts) == 0 {
		return "000000000000"
	}
	sort.Strings(parts)
	return truncatedSHA256(strings.Join(parts, ","))
}

func ja4ExtensionHash(hello *parsedClientHello) string {
	parts := hexParts(hello.extensionTypes, func(value uint16) bool {
		return value == 0 || value == 16
	})
	if len(parts) == 0 {
		return "000000000000"
	}
	sort.Strings(parts)
	raw := strings.Join(parts, ",")
	signatures := hexParts(hello.signatureAlgorithms, func(uint16) bool { return false })
	if len(signatures) > 0 {
		raw += "_" + strings.Join(signatures, ",")
	}
	return truncatedSHA256(raw)
}

func hexParts(values []uint16, extraDrop func(uint16) bool) []string {
	parts := make([]string, 0, len(values))
	for _, value := range values {
		if isGREASEUint16(value) || extraDrop(value) {
			continue
		}
		parts = append(parts, fmt.Sprintf("%04x", value))
	}
	return parts
}

func truncatedSHA256(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])[:12]
}

type clientHelloTapConn struct {
	net.Conn
	key  net.Conn
	mu   sync.Mutex
	buf  []byte
	done bool
}

func newClientHelloTapConn(inner net.Conn, key net.Conn) *clientHelloTapConn {
	if key == nil {
		key = inner
	}
	return &clientHelloTapConn{Conn: inner, key: key}
}

func (c *clientHelloTapConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.observe(p[:n])
	}
	return n, err
}

func (c *clientHelloTapConn) observe(chunk []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return
	}
	c.buf = append(c.buf, chunk...)
	if fingerprint, ok := scanClientHello(c.buf); ok {
		rememberInboundClientHello(c.key, fingerprint)
		c.done = true
		c.buf = nil
		return
	}
	if len(c.buf) > maxClientHelloCaptureBytes {
		c.done = true
		c.buf = nil
	}
}

func scanClientHello(buf []byte) (clientHelloFingerprint, bool) {
	if fingerprint, ok := parseHelloAt(buf, 0); ok {
		return fingerprint, true
	}
	marker := []byte("\r\n\r\n")
	index := bytes.Index(buf, marker)
	if index >= 0 {
		if fingerprint, ok := parseHelloAt(buf, index+len(marker)); ok {
			return fingerprint, true
		}
	}
	return clientHelloFingerprint{}, false
}

func parseHelloAt(buf []byte, offset int) (clientHelloFingerprint, bool) {
	if offset < 0 || len(buf)-offset < 5 || buf[offset] != 0x16 {
		return clientHelloFingerprint{}, false
	}
	version := binary.BigEndian.Uint16(buf[offset+1 : offset+3])
	if version < 0x0300 || version > 0x0304 {
		return clientHelloFingerprint{}, false
	}
	recordLen := int(binary.BigEndian.Uint16(buf[offset+3 : offset+5]))
	if recordLen <= 0 || recordLen > 18432 || len(buf)-offset < 5+recordLen {
		return clientHelloFingerprint{}, false
	}
	parsed, err := parseClientHelloRecord(buf[offset : offset+5+recordLen])
	if err != nil {
		return clientHelloFingerprint{}, false
	}
	return fingerprintClientHello(parsed), true
}

func rememberInboundClientHello(conn net.Conn, fingerprint clientHelloFingerprint) {
	if key, ok := connIdentity(conn); ok {
		clientHelloFingerprints.Store(key, fingerprint)
	}
}

func lookupInboundClientHello(conn net.Conn) (clientHelloFingerprint, bool) {
	key, ok := connIdentity(conn)
	if !ok {
		return clientHelloFingerprint{}, false
	}
	value, found := clientHelloFingerprints.Load(key)
	if !found {
		return clientHelloFingerprint{}, false
	}
	fingerprint, ok := value.(clientHelloFingerprint)
	return fingerprint, ok
}

func forgetInboundClientHello(conn net.Conn) {
	if key, ok := connIdentity(conn); ok {
		clientHelloFingerprints.Delete(key)
	}
}

func resetClientHelloFingerprintsForTest() {
	clientHelloFingerprints.Range(func(key, _ any) bool {
		clientHelloFingerprints.Delete(key)
		return true
	})
}

func connIdentity(conn net.Conn) (uintptr, bool) {
	if conn == nil {
		return 0, false
	}
	value := reflect.ValueOf(conn)
	if value.Kind() != reflect.Ptr || value.IsNil() {
		return 0, false
	}
	return value.Pointer(), true
}

func attachInboundTLSFingerprint(info *TLSInfo, conn net.Conn) *TLSInfo {
	fingerprint, ok := lookupInboundClientHello(conn)
	if !ok {
		return info
	}
	if info == nil {
		info = &TLSInfo{}
	}
	info.JA3Fingerprint = fingerprint.JA3Fingerprint
	info.JA3Raw = fingerprint.JA3Raw
	info.JA4Fingerprint = fingerprint.JA4Fingerprint
	return info
}

func installInboundClientHelloTap(conn net.Conn) {
	if conn == nil {
		return
	}
	if spliceClientHelloTap(conn) {
		return
	}
	log.Printf("[PROXY] client hello tap was not installed on %T", conn)
}

func spliceClientHelloTap(conn net.Conn) bool {
	value := reflect.ValueOf(conn)
	if value.Kind() != reflect.Ptr || value.IsNil() {
		return false
	}
	elem := value.Elem()
	if elem.Kind() != reflect.Struct {
		return false
	}
	readerField := elem.FieldByName("r")
	innerField := elem.FieldByName("Conn")
	if !readerField.IsValid() || !innerField.IsValid() {
		return false
	}
	if readerField.Type() != reflect.TypeOf((*bufio.Reader)(nil)) {
		return false
	}
	if innerField.Kind() != reflect.Interface || innerField.IsNil() {
		return false
	}
	inner, ok := innerField.Interface().(net.Conn)
	if !ok || inner == nil {
		return false
	}
	// Leave Conn as the original *net.TCPConn. go-mitmproxy closes the client
	// side with Conn.(*net.TCPConn).CloseRead(), which panics if that field
	// is replaced by the tap wrapper. Reads already go through r.
	tap := newClientHelloTapConn(inner, conn)
	return setReflectField(readerField, reflect.ValueOf(bufio.NewReader(tap)))
}

func setReflectField(field reflect.Value, value reflect.Value) bool {
	if !field.IsValid() || !value.IsValid() || !value.Type().AssignableTo(field.Type()) {
		return false
	}
	if field.CanSet() {
		field.Set(value)
		return true
	}
	if !field.CanAddr() {
		return false
	}
	reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().Set(value)
	return true
}
