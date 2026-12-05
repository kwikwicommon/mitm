package mitm

import (
	"bufio"
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestJA3FingerprintIsMD5OfRaw(t *testing.T) {
	record := buildClientHelloRecord(clientHelloSpec{
		recordVersion: 0x0301,
		legacyVersion: 0x0303,
		ciphers:       []uint16{0x0a0a, 0x1301, 0x1302, 0xc02f},
		extensions: []clientHelloExt{
			extSNI("example.com"),
			extALPN("h2"),
			extUint16List(10, []uint16{0x0a0a, 0x001d}),
			extUint8List(11, []byte{0x00}),
			extUint16List(13, []uint16{0x0403, 0x0804}),
			extSupportedVersions([]uint16{0x0a0a, 0x0304, 0x0303}),
			{typ: 0x1a1a, data: []byte{0x00}},
		},
	})
	parsed, err := parseClientHelloRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := fingerprintClientHello(parsed)
	const wantRaw = "771,4865-4866-49199,0-16-10-11-13-43,29,0"
	if fingerprint.JA3Raw != wantRaw {
		t.Fatalf("JA3 raw = %q", fingerprint.JA3Raw)
	}
	sum := md5.Sum([]byte(fingerprint.JA3Raw))
	wantMD5 := hex.EncodeToString(sum[:])
	if fingerprint.JA3Fingerprint != wantMD5 {
		t.Fatalf("JA3 = %s, md5(raw) = %s", fingerprint.JA3Fingerprint, wantMD5)
	}
	if len(fingerprint.JA3Fingerprint) != 32 {
		t.Fatalf("JA3 length = %d", len(fingerprint.JA3Fingerprint))
	}
	if fingerprint.JA3Fingerprint != strings.ToLower(fingerprint.JA3Fingerprint) {
		t.Fatalf("JA3 is not lowercase: %s", fingerprint.JA3Fingerprint)
	}
}

func TestJA3OmitsGrease(t *testing.T) {
	record := buildClientHelloRecord(clientHelloSpec{
		recordVersion: 0x0301,
		legacyVersion: 0x0303,
		ciphers:       []uint16{0x0a0a, 0x1301},
		extensions: []clientHelloExt{
			{typ: 0x1a1a, data: []byte{0x00}},
			extUint16List(10, []uint16{0x0a0a, 0x001d}),
		},
	})
	parsed, err := parseClientHelloRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	raw := buildJA3Raw(parsed)
	parts := strings.Split(raw, ",")
	if len(parts) != 5 {
		t.Fatalf("JA3 raw = %q", raw)
	}
	if parts[1] != "4865" {
		t.Fatalf("ciphers = %s", parts[1])
	}
	if strings.Contains(parts[1], "2570") || strings.Contains(parts[2], "6682") || strings.Contains(parts[3], "2570") {
		t.Fatalf("GREASE leaked into %s", raw)
	}
}

func TestJA3JA4ConstructedHello(t *testing.T) {
	record := buildClientHelloRecord(clientHelloSpec{
		recordVersion: 0x0301,
		legacyVersion: 0x0303,
		ciphers:       []uint16{0x0a0a, 0x1301, 0x1302, 0xc02f},
		extensions: []clientHelloExt{
			extSNI("example.com"),
			extALPN("h2"),
			extUint16List(10, []uint16{0x0a0a, 0x001d}),
			extUint8List(11, []byte{0x00}),
			extUint16List(13, []uint16{0x0403, 0x0804}),
			extSupportedVersions([]uint16{0x0a0a, 0x0304, 0x0303}),
			{typ: 0x1a1a, data: []byte{0x00}},
		},
	})
	parsed, err := parseClientHelloRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	got := buildJA4(parsed, false)
	cipherHash := independentTruncatedSHA256("1301,1302,c02f")
	extensionHash := independentTruncatedSHA256("000a,000b,000d,002b_0403,0804")
	want := "t13d0306h2_" + cipherHash + "_" + extensionHash
	if got != want {
		t.Fatalf("JA4 = %s, want %s", got, want)
	}
	if !strings.HasPrefix(buildJA4(parsed, true), "q13d0306h2_") {
		t.Fatalf("QUIC JA4 = %s", buildJA4(parsed, true))
	}
}

func TestJA3JA4Http11Alpn(t *testing.T) {
	record := buildClientHelloRecord(clientHelloSpec{
		recordVersion: 0x0303,
		legacyVersion: 0x0303,
		ciphers:       []uint16{0x1301},
		extensions:    []clientHelloExt{extALPN("http/1.1")},
	})
	parsed, err := parseClientHelloRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	got := buildJA4(parsed, false)
	if !strings.HasPrefix(got, "t12i0101h1_") {
		t.Fatalf("JA4 = %s", got)
	}
}

func TestJA3JA4RecordVersionFallback(t *testing.T) {
	record := buildClientHelloRecord(clientHelloSpec{
		recordVersion: 0x0303,
		legacyVersion: 0x0301,
		ciphers:       []uint16{0x1301},
	})
	parsed, err := parseClientHelloRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	if buildJA3Raw(parsed) != "769,4865,,," {
		t.Fatalf("JA3 raw = %s", buildJA3Raw(parsed))
	}
	want := "t12i010000_" + independentTruncatedSHA256("1301") + "_000000000000"
	if got := buildJA4(parsed, false); got != want {
		t.Fatalf("JA4 = %s, want %s", got, want)
	}
}

func TestTLSClientHelloWrapperReplaysBytes(t *testing.T) {
	record := buildClientHelloRecord(clientHelloSpec{
		recordVersion: 0x0301,
		legacyVersion: 0x0303,
		ciphers:       []uint16{0x1301, 0x0a0a},
		extensions:    []clientHelloExt{extSNI("example.com"), extALPN("h2")},
	})
	inner := newChunkConn(record, 1)
	tap := newClientHelloTapConn(inner, inner)
	got, err := io.ReadAll(tap)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, record) {
		t.Fatalf("wrapper returned %d bytes, want %d", len(got), len(record))
	}
	fingerprint, ok := lookupInboundClientHello(inner)
	if !ok {
		t.Fatal("missing client hello fingerprint")
	}
	parsed, err := parseClientHelloRecord(record)
	if err != nil {
		t.Fatal(err)
	}
	want := fingerprintClientHello(parsed)
	if fingerprint != want {
		t.Fatalf("stored %#v, want %#v", fingerprint, want)
	}
	sum := md5.Sum([]byte(want.JA3Raw))
	if fingerprint.JA3Fingerprint != hex.EncodeToString(sum[:]) {
		t.Fatalf("stored JA3 %s does not match md5 of %s", fingerprint.JA3Fingerprint, want.JA3Raw)
	}
	forgetInboundClientHello(inner)
}

func TestTLSClientHelloAfterHTTPPreamble(t *testing.T) {
	record := buildClientHelloRecord(clientHelloSpec{
		recordVersion: 0x0303,
		legacyVersion: 0x0303,
		ciphers:       []uint16{0x1301},
		extensions:    []clientHelloExt{extALPN("h2"), extSupportedVersions([]uint16{0x0304})},
	})
	payload := append([]byte("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"), record...)
	inner := newChunkConn(payload, 5)
	wrap := &helloTapWrap{Conn: inner, r: bufio.NewReader(inner)}
	if !spliceClientHelloTap(wrap) {
		t.Fatal("failed to splice client hello tap")
	}
	if wrap.Conn != inner {
		t.Fatalf("splice replaced underlying conn with %T", wrap.Conn)
	}
	got, err := io.ReadAll(wrap)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("spliced wrapper returned %d bytes, want %d", len(got), len(payload))
	}
	fingerprint, ok := lookupInboundClientHello(wrap)
	if !ok {
		t.Fatal("missing fingerprint after HTTP preamble")
	}
	if !strings.HasPrefix(fingerprint.JA4Fingerprint, "t13i") {
		t.Fatalf("JA4 = %s", fingerprint.JA4Fingerprint)
	}
	info := attachInboundTLSFingerprint(nil, wrap)
	if info == nil || info.JA3Raw == "" || info.JA3Fingerprint != fingerprint.JA3Fingerprint {
		t.Fatalf("attach = %#v", info)
	}
	forgetInboundClientHello(wrap)
}

func TestTLSExtractInfoCopiesALPNAndResume(t *testing.T) {
	info := extractTLSInfo(&tls.ConnectionState{
		Version:            tls.VersionTLS13,
		CipherSuite:        tls.TLS_AES_128_GCM_SHA256,
		ServerName:         "example.com",
		NegotiatedProtocol: "h2",
		DidResume:          true,
	})
	if info == nil {
		t.Fatal("missing tls info")
	}
	if info.NegotiatedALPN != "h2" || !info.SessionReused {
		t.Fatalf("alpn=%q resumed=%v", info.NegotiatedALPN, info.SessionReused)
	}
	if info.Protocol != "TLS 1.3" {
		t.Fatalf("protocol = %s", info.Protocol)
	}
}

type clientHelloExt struct {
	typ  uint16
	data []byte
}

type clientHelloSpec struct {
	recordVersion uint16
	legacyVersion uint16
	ciphers       []uint16
	extensions    []clientHelloExt
}

func buildClientHelloRecord(spec clientHelloSpec) []byte {
	var hello bytes.Buffer
	_ = binary.Write(&hello, binary.BigEndian, spec.legacyVersion)
	hello.Write(bytes.Repeat([]byte{0x11}, 32))
	hello.WriteByte(0)
	var ciphers bytes.Buffer
	for _, cipher := range spec.ciphers {
		_ = binary.Write(&ciphers, binary.BigEndian, cipher)
	}
	_ = binary.Write(&hello, binary.BigEndian, uint16(ciphers.Len()))
	hello.Write(ciphers.Bytes())
	hello.WriteByte(1)
	hello.WriteByte(0)
	if len(spec.extensions) > 0 {
		var extensions bytes.Buffer
		for _, extension := range spec.extensions {
			_ = binary.Write(&extensions, binary.BigEndian, extension.typ)
			_ = binary.Write(&extensions, binary.BigEndian, uint16(len(extension.data)))
			extensions.Write(extension.data)
		}
		_ = binary.Write(&hello, binary.BigEndian, uint16(extensions.Len()))
		hello.Write(extensions.Bytes())
	}

	var handshake bytes.Buffer
	handshake.WriteByte(1)
	n := hello.Len()
	handshake.Write([]byte{byte(n >> 16), byte(n >> 8), byte(n)})
	handshake.Write(hello.Bytes())

	var record bytes.Buffer
	record.WriteByte(22)
	_ = binary.Write(&record, binary.BigEndian, spec.recordVersion)
	_ = binary.Write(&record, binary.BigEndian, uint16(handshake.Len()))
	record.Write(handshake.Bytes())
	return record.Bytes()
}

func extSNI(host string) clientHelloExt {
	var name bytes.Buffer
	name.WriteByte(0)
	_ = binary.Write(&name, binary.BigEndian, uint16(len(host)))
	name.WriteString(host)
	var data bytes.Buffer
	_ = binary.Write(&data, binary.BigEndian, uint16(name.Len()))
	data.Write(name.Bytes())
	return clientHelloExt{typ: 0, data: data.Bytes()}
}

func extALPN(protocols ...string) clientHelloExt {
	var names bytes.Buffer
	for _, protocol := range protocols {
		names.WriteByte(byte(len(protocol)))
		names.WriteString(protocol)
	}
	var data bytes.Buffer
	_ = binary.Write(&data, binary.BigEndian, uint16(names.Len()))
	data.Write(names.Bytes())
	return clientHelloExt{typ: 16, data: data.Bytes()}
}

func extUint16List(typ uint16, values []uint16) clientHelloExt {
	var list bytes.Buffer
	for _, value := range values {
		_ = binary.Write(&list, binary.BigEndian, value)
	}
	var data bytes.Buffer
	_ = binary.Write(&data, binary.BigEndian, uint16(list.Len()))
	data.Write(list.Bytes())
	return clientHelloExt{typ: typ, data: data.Bytes()}
}

func extUint8List(typ uint16, values []byte) clientHelloExt {
	data := append([]byte{byte(len(values))}, values...)
	return clientHelloExt{typ: typ, data: data}
}

func extSupportedVersions(values []uint16) clientHelloExt {
	var list bytes.Buffer
	for _, value := range values {
		_ = binary.Write(&list, binary.BigEndian, value)
	}
	data := append([]byte{byte(list.Len())}, list.Bytes()...)
	return clientHelloExt{typ: 43, data: data}
}

type helloTapWrap struct {
	net.Conn
	r *bufio.Reader
}

func (c *helloTapWrap) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

type chunkConn struct {
	data []byte
	step int
	off  int
}

func newChunkConn(data []byte, step int) *chunkConn {
	if step < 1 {
		step = 1
	}
	return &chunkConn{data: append([]byte(nil), data...), step: step}
}

func (c *chunkConn) Read(p []byte) (int, error) {
	if c.off >= len(c.data) {
		return 0, io.EOF
	}
	n := c.step
	if n > len(p) {
		n = len(p)
	}
	if n > len(c.data)-c.off {
		n = len(c.data) - c.off
	}
	copy(p, c.data[c.off:c.off+n])
	c.off += n
	return n, nil
}

func (c *chunkConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *chunkConn) Close() error                { return nil }
func (c *chunkConn) LocalAddr() net.Addr         { return chunkAddr("local") }
func (c *chunkConn) RemoteAddr() net.Addr        { return chunkAddr("remote") }
func (c *chunkConn) SetDeadline(time.Time) error { return nil }
func (c *chunkConn) SetReadDeadline(time.Time) error {
	return nil
}
func (c *chunkConn) SetWriteDeadline(time.Time) error { return nil }

type chunkAddr string

func (a chunkAddr) Network() string { return "tcp" }
func (a chunkAddr) String() string  { return string(a) }

func independentTruncatedSHA256(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])[:12]
}
