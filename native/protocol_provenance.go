package mitm

import (
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"strings"

	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const zeroClientConnID = "00000000-0000-0000-0000-000000000000"

// flowRequestSourceProvenance builds HTTP/2 sourceProvenance for a proxied
// request. HTTP/1.1 returns nil so the JSON object is omitted entirely.
func flowRequestSourceProvenance(req *proxy.Request, client *proxy.ClientConn) map[string]any {
	if req == nil {
		return nil
	}
	raw := req.Raw()
	proto := strings.TrimSpace(req.Proto)
	major := 0
	if raw != nil {
		major = raw.ProtoMajor
		if proto == "" {
			proto = raw.Proto
		}
		return clientRequestSourceProvenance(raw, proto, major, client, nil)
	}
	synthetic := &http.Request{
		Method: req.Method,
		URL:    req.URL,
		Proto:  proto,
		Host:   urlHost(req.URL),
	}
	if req.URL != nil {
		synthetic.RequestURI = req.URL.RequestURI()
	}
	return clientRequestSourceProvenance(synthetic, proto, major, client, nil)
}

// clientRequestSourceProvenance writes the capture identity QuicSessionAttribution
// already reads. HTTP/2 uses streamId and connectionId. HTTP/3 uses quicStreamId
// and quicConnectionId. Other protocols, including HTTP/1.1, return nil.
func clientRequestSourceProvenance(r *http.Request, proto string, protoMajor int, client *proxy.ClientConn, w http.ResponseWriter) map[string]any {
	switch {
	case isHTTP2Protocol(proto, protoMajor):
		return composeSourceProvenance(http2StreamID(r), http2ConnectionID(client), nil, "", requestPseudoHeaders(r, true))
	case isHTTP3Protocol(proto, protoMajor):
		streamID, ok := http3StreamID(r)
		var quicStreamID *int
		if ok {
			quicStreamID = &streamID
		}
		return composeSourceProvenance(nil, "", quicStreamID, http3ConnectionID(w), requestPseudoHeaders(r, true))
	default:
		return nil
	}
}

// responseSourceProvenance is the response payload. It keeps the request's
// stream and connection identifiers and records only :status. Request
// pseudo-headers are preserved by mergeSourceProvenance.
func responseSourceProvenance(request map[string]any, statusCode int) map[string]any {
	out := map[string]any{}
	copyIdentityKeys(out, request)
	if statusCode > 0 {
		out["pseudoHeaders"] = map[string]any{
			":status": strconv.Itoa(statusCode),
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// mergeSourceProvenance overlays response provenance onto the request.
// pseudoHeaders is merged key by key so :status does not drop :method,
// :scheme, :authority, or :path.
func mergeSourceProvenance(base, overlay map[string]any) map[string]any {
	if len(base) == 0 && len(overlay) == 0 {
		return nil
	}
	merged := make(map[string]any, len(base)+len(overlay))
	for key, value := range base {
		merged[key] = value
	}
	for key, value := range overlay {
		if key == "pseudoHeaders" {
			headers := mergePseudoHeaders(merged[key], value)
			if len(headers) == 0 {
				delete(merged, "pseudoHeaders")
				continue
			}
			merged[key] = headers
			continue
		}
		merged[key] = value
	}
	if len(merged) == 0 {
		return nil
	}
	return merged
}

func mergePseudoHeaders(base, overlay any) map[string]any {
	merged := map[string]any{}
	copyPseudoHeaderMap(merged, base)
	copyPseudoHeaderMap(merged, overlay)
	return merged
}

func copyPseudoHeaderMap(dst map[string]any, value any) {
	headers, ok := value.(map[string]any)
	if !ok {
		return
	}
	for key, headerValue := range headers {
		dst[key] = headerValue
	}
}

func copyIdentityKeys(dst, src map[string]any) {
	if src == nil {
		return
	}
	for _, key := range []string{"streamId", "connectionId", "quicStreamId", "quicConnectionId", "captureSource", "deviceId"} {
		if value, ok := src[key]; ok {
			dst[key] = value
		}
	}
}

func composeSourceProvenance(streamID *int, connectionID string, quicStreamID *int, quicConnectionID string, pseudo map[string]string) map[string]any {
	out := map[string]any{}
	if streamID != nil {
		out["streamId"] = *streamID
	}
	if connectionID != "" {
		out["connectionId"] = connectionID
	}
	if quicStreamID != nil {
		out["quicStreamId"] = *quicStreamID
	}
	if quicConnectionID != "" {
		out["quicConnectionId"] = quicConnectionID
	}
	if len(pseudo) > 0 {
		headers := make(map[string]any, len(pseudo))
		for key, value := range pseudo {
			headers[key] = value
		}
		out["pseudoHeaders"] = headers
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func isHTTP2Protocol(proto string, protoMajor int) bool {
	if protoMajor == 2 {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "http/2.0", "http/2", "h2", "h2c":
		return true
	default:
		return false
	}
}

func isHTTP3Protocol(proto string, protoMajor int) bool {
	if protoMajor == 3 {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "http/3.0", "http/3", "h3":
		return true
	default:
		return false
	}
}

func requestPseudoHeaders(r *http.Request, defaultHTTPS bool) map[string]string {
	scheme := ""
	if r != nil && r.URL != nil {
		scheme = r.URL.Scheme
	}
	if scheme == "" && defaultHTTPS {
		scheme = "https"
	}
	method := "GET"
	if r != nil && r.Method != "" {
		method = r.Method
	}
	return map[string]string{
		":method":    method,
		":scheme":    scheme,
		":authority": pseudoAuthority(r),
		":path":      pseudoPath(r),
	}
}

func pseudoAuthority(r *http.Request) string {
	if r == nil {
		return ""
	}
	if r.Host != "" {
		return r.Host
	}
	return urlHost(r.URL)
}

func pseudoPath(r *http.Request) string {
	if r == nil {
		return "/"
	}
	if r.RequestURI != "" && !strings.Contains(r.RequestURI, "://") {
		return r.RequestURI
	}
	if r.URL == nil {
		return "/"
	}
	path := r.URL.Path
	if path == "" {
		path = "/"
	}
	if r.URL.RawQuery != "" {
		return path + "?" + r.URL.RawQuery
	}
	return path
}

func urlHost(u *url.URL) string {
	if u == nil {
		return ""
	}
	return u.Host
}

func flowClientConn(f *proxy.Flow) *proxy.ClientConn {
	if f == nil || f.ConnContext == nil {
		return nil
	}
	return f.ConnContext.ClientConn
}

// http2ConnectionID prefers the proxy's stable client connection id.
// It is a TCP connection id, not a QUIC connection id. When that id is unset,
// the fallback is the local and remote address:port pair.
func http2ConnectionID(client *proxy.ClientConn) string {
	if client == nil {
		return ""
	}
	id := client.Id.String()
	if id != "" && id != zeroClientConnID {
		return id
	}
	if client.Conn == nil {
		return ""
	}
	return tcpConnectionID(client.Conn)
}

func tcpConnectionID(conn net.Conn) string {
	if conn == nil {
		return ""
	}
	local := ""
	if addr := conn.LocalAddr(); addr != nil {
		local = addr.String()
	}
	remote := ""
	if addr := conn.RemoteAddr(); addr != nil {
		remote = addr.String()
	}
	if local == "" && remote == "" {
		return ""
	}
	return local + "|" + remote
}

// http2StreamID reads the HTTP/2 stream id from the net/http request body.
// x/net/http2 stores it on an unexported request body as field stream.id.
// Reflection failure leaves the id unset instead of inventing one.
func http2StreamID(r *http.Request) *int {
	if r == nil || r.Body == nil {
		return nil
	}
	id, ok := reflectedNestedUint(reflect.ValueOf(r.Body), "stream", "id")
	if !ok {
		return nil
	}
	value := int(id)
	return &value
}

func reflectedNestedUint(value reflect.Value, outerName, innerName string) (uint64, bool) {
	value = derefReflect(value)
	if !value.IsValid() || value.Kind() != reflect.Struct {
		return 0, false
	}
	outer := value.FieldByName(outerName)
	if !outer.IsValid() {
		return 0, false
	}
	outer = derefReflect(outer)
	if !outer.IsValid() || outer.Kind() != reflect.Struct {
		return 0, false
	}
	inner := outer.FieldByName(innerName)
	if !inner.IsValid() {
		return 0, false
	}
	switch {
	case inner.CanUint():
		return inner.Uint(), true
	case inner.CanInt():
		number := inner.Int()
		if number < 0 {
			return 0, false
		}
		return uint64(number), true
	default:
		return 0, false
	}
}

func derefReflect(value reflect.Value) reflect.Value {
	for value.IsValid() && (value.Kind() == reflect.Interface || value.Kind() == reflect.Pointer) {
		if value.IsNil() {
			return reflect.Value{}
		}
		value = value.Elem()
	}
	return value
}

func http3StreamID(r *http.Request) (int, bool) {
	if r == nil || r.Body == nil {
		return 0, false
	}
	stream, ok := r.Body.(interface{ StreamID() quic.StreamID })
	if !ok {
		return 0, false
	}
	return int(stream.StreamID()), true
}

// http3ConnectionID reads the QUIC connection ID without hijacking the stream.
// http3.Conn has LocalAddr, RemoteAddr, and ConnectionState, but no exported
// connection ID. Connection() only returns that conn. The real ID bytes are
// taken from the unexported *quic.Conn in field conn: connIDGenerator's
// initial source connection ID (activeSrcConnIDs sequence 0), hex-encoded.
// If that map is empty, handshakeDestConnID is used, then logID when it is
// already the hex connection ID.
func http3ConnectionID(w http.ResponseWriter) string {
	if w == nil {
		return ""
	}
	reader, ok := w.(interface{ Connection() *http3.Conn })
	if !ok {
		return ""
	}
	return quicConnectionIDHex(reader.Connection())
}

func quicConnectionIDHex(conn *http3.Conn) string {
	if conn == nil {
		return ""
	}
	return quicConnectionIDFromValue(reflect.ValueOf(conn))
}

func quicConnectionIDFromValue(conn reflect.Value) string {
	quicConn := derefField(conn, "conn")
	if !quicConn.IsValid() || quicConn.Kind() != reflect.Struct {
		return ""
	}
	if id := sourceConnectionIDHex(quicConn); id != "" {
		return id
	}
	if id := connectionIDHex(derefField(quicConn, "handshakeDestConnID")); id != "" {
		return id
	}
	logID := quicConn.FieldByName("logID")
	if logID.IsValid() && logID.Kind() == reflect.String {
		value := strings.TrimSpace(logID.String())
		if value != "" && value != "(empty)" {
			return value
		}
	}
	return ""
}

func sourceConnectionIDHex(quicConn reflect.Value) string {
	generator := derefField(quicConn, "connIDGenerator")
	if !generator.IsValid() || generator.Kind() != reflect.Struct {
		return ""
	}
	active := generator.FieldByName("activeSrcConnIDs")
	if !active.IsValid() || active.Kind() != reflect.Map || active.Len() == 0 {
		return ""
	}
	zero := active.MapIndex(reflect.ValueOf(uint64(0)))
	if id := connectionIDHex(zero); id != "" {
		return id
	}
	bestSeq := ^uint64(0)
	var best reflect.Value
	for _, key := range active.MapKeys() {
		if !key.CanUint() {
			continue
		}
		seq := key.Uint()
		if seq < bestSeq {
			bestSeq = seq
			best = active.MapIndex(key)
		}
	}
	return connectionIDHex(best)
}

func connectionIDHex(id reflect.Value) string {
	id = derefReflect(id)
	if !id.IsValid() || id.Kind() != reflect.Struct {
		return ""
	}
	length := id.FieldByName("l")
	raw := id.FieldByName("b")
	if !length.IsValid() || !length.CanUint() || !raw.IsValid() || raw.Kind() != reflect.Array {
		return ""
	}
	n := int(length.Uint())
	if n <= 0 || n > raw.Len() {
		return ""
	}
	buf := make([]byte, n)
	for i := 0; i < n; i++ {
		element := raw.Index(i)
		if !element.CanUint() {
			return ""
		}
		buf[i] = byte(element.Uint())
	}
	return hex.EncodeToString(buf)
}

func derefField(value reflect.Value, name string) reflect.Value {
	value = derefReflect(value)
	if !value.IsValid() || value.Kind() != reflect.Struct {
		return reflect.Value{}
	}
	return derefReflect(value.FieldByName(name))
}
