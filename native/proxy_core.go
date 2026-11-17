package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang/groupcache/lru"
	"github.com/golang/groupcache/singleflight"
	"github.com/lqqyt2423/go-mitmproxy/cert"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
)

// CallbackFunc defines the bridge callback signature.
type CallbackFunc func(int64, string, string)

var (
	mitmProxy *proxy.Proxy
	proxyMu   sync.Mutex

	// Dart callback registered by the Flutter layer.
	dartCallback CallbackFunc
	callbackMu   sync.RWMutex
	callbackWG   sync.WaitGroup

	requestInterceptionEnabled = true
	requestInterceptionMu      sync.RWMutex

	// Pending request channels keyed by request ID.
	pendingRequests sync.Map
	pendingActionMu sync.Mutex

	// SSL bypass domains that should not be intercepted.
	sslBypassList  []string
	sslBypassMutex sync.RWMutex

	// Explicit upstream proxy configuration.
	upstreamProxyURL   string
	upstreamProxyMutex sync.RWMutex

	// Host patterns that skip the upstream proxy and connect directly.
	upstreamProxyBypassList  []string
	upstreamProxyBypassMutex sync.RWMutex

	// Custom CA certificate paths provided by the app.
	customCertPathMu sync.RWMutex
	customCertPath   string
	customKeyPath    string

	// Legacy caches kept for non-callback compatibility mode.
	requestCache  []RequestData
	responseCache []ResponseData
	cacheMutex    sync.Mutex
)

const (
	legacyCacheLimit     = 10000
	pendingActionTimeout = 30 * time.Second
)

// Action describes the action returned from Dart.
type Action struct {
	TimeoutMs     int               `json:"timeoutMs,omitempty"`
	TimeoutAction string            `json:"timeoutAction,omitempty"`
	Type          string            `json:"type"` // "continue", "drop", "modify", "mock"
	Headers       map[string]string `json:"headers,omitempty"`
	RemoveHeaders []string          `json:"removeHeaders,omitempty"`
	Body          string            `json:"body,omitempty"`
	BodyBase64    string            `json:"bodyBase64,omitempty"`
	Method        string            `json:"method,omitempty"`
	URL           string            `json:"url,omitempty"`
	StatusCode    int               `json:"statusCode,omitempty"`
	DelayMs       int               `json:"delayMs,omitempty"`
	BodyOps       []BodyOp          `json:"bodyOps,omitempty"`
}

// BodyOp is one ordered body mutation inside a modify action.
// set replaces the whole body. replace rewrites matches in the current bytes.
type BodyOp struct {
	Op      string `json:"op"`
	Target  string `json:"target"`
	Body    string `json:"body,omitempty"`
	Find    string `json:"find,omitempty"`
	Replace string `json:"replace,omitempty"`
	Regex   bool   `json:"regex,omitempty"`
}

// TLSInfo stores upstream TLS connection details.
type TLSInfo struct {
	Protocol       string     `json:"protocol"`                 // TLS protocol version such as "TLS 1.3".
	CipherSuite    string     `json:"cipherSuite"`              // Negotiated cipher suite name.
	ServerName     string     `json:"serverName"`               // Server Name Indication value.
	CertChain      []CertInfo `json:"certChain"`                // Peer certificate chain details.
	JA3Fingerprint string     `json:"ja3Fingerprint,omitempty"` // MD5 hex of the JA3 raw string.
	JA3Raw         string     `json:"ja3Raw,omitempty"`         // SSLVersion,Ciphers,Extensions,Curves,PointFormats.
	JA4Fingerprint string     `json:"ja4Fingerprint,omitempty"` // FoxIO JA4 fingerprint.
	NegotiatedALPN string     `json:"negotiatedAlpn,omitempty"` // ConnectionState.NegotiatedProtocol.
	SessionReused  bool       `json:"sessionReused,omitempty"`  // ConnectionState.DidResume.
}

// CertInfo stores a single certificate description.
type CertInfo struct {
	Subject      string   `json:"subject"`
	Issuer       string   `json:"issuer"`
	NotBefore    string   `json:"notBefore"`
	NotAfter     string   `json:"notAfter"`
	SerialNumber string   `json:"serialNumber"`
	DNSNames     []string `json:"dnsNames"`
}

type HeaderEntry struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type RequestData struct {
	ID               int64                         `json:"id"`
	Method           string                        `json:"method"`
	URL              string                        `json:"url"`
	Headers          map[string]string             `json:"headers,omitempty"`
	HeaderEntries    []HeaderEntry                 `json:"headerEntries,omitempty"`
	Body             string                        `json:"body,omitempty"`
	BodyBase64       string                        `json:"bodyBase64,omitempty"`
	BodySize         int                           `json:"bodySize"`
	BodyTruncated    bool                          `json:"bodyTruncated"`
	ContentEncoding  string                        `json:"contentEncoding,omitempty"`
	Timestamp        time.Time                     `json:"timestamp"`
	Host             string                        `json:"host"`
	Path             string                        `json:"path"`
	Query            string                        `json:"query"`
	Protocol         string                        `json:"protocol"`
	ProtocolVersion  string                        `json:"protocolVersion"`
	IsWebSocket      bool                          `json:"isWebSocket"`
	IsSSE            bool                          `json:"isSSE"`
	ClientAddress    string                        `json:"clientAddress,omitempty"`
	ClientPort       int                           `json:"clientPort,omitempty"`
	TrafficPolicy    *TrafficPolicyExecutionResult `json:"trafficPolicy,omitempty"`
	SourceProvenance map[string]any                `json:"sourceProvenance,omitempty"`
}

type ResponseData struct {
	RequestID        int64                         `json:"requestId"`
	StatusCode       int                           `json:"statusCode"`
	Headers          map[string]string             `json:"headers,omitempty"`
	HeaderEntries    []HeaderEntry                 `json:"headerEntries,omitempty"`
	Body             string                        `json:"body,omitempty"`
	BodyBase64       string                        `json:"bodyBase64,omitempty"`
	BodySize         int                           `json:"bodySize"`
	BodyTruncated    bool                          `json:"bodyTruncated"`
	ContentEncoding  string                        `json:"contentEncoding,omitempty"`
	Duration         int64                         `json:"duration"`
	ProtocolVersion  string                        `json:"protocolVersion"`
	IsWebSocket      bool                          `json:"isWebSocket"`
	IsSSE            bool                          `json:"isSSE"`
	TLSInfo          *TLSInfo                      `json:"tlsInfo,omitempty"`
	TrafficPolicy    *TrafficPolicyExecutionResult `json:"trafficPolicy,omitempty"`
	Timing           *RequestTiming                `json:"timing,omitempty"`
	Timestamp        time.Time                     `json:"timestamp"`
	SourceProvenance map[string]any                `json:"sourceProvenance,omitempty"`
}

type RequestTiming struct {
	DNSMs               *int64 `json:"dnsMs,omitempty"`
	ConnectMs           *int64 `json:"connectMs,omitempty"`
	TLSMs               *int64 `json:"tlsMs,omitempty"`
	RequestSendMs       *int64 `json:"requestSendMs,omitempty"`
	TTFBMs              *int64 `json:"ttfbMs,omitempty"`
	DownloadMs          *int64 `json:"downloadMs,omitempty"`
	TotalMs             *int64 `json:"totalMs,omitempty"`
	FirstResponseByteAt string `json:"firstResponseByteAt,omitempty"`
	Protocol            string `json:"protocol,omitempty"`
	ConnectionReused    bool   `json:"connectionReused,omitempty"`
	ConnectionWasIdle   *bool  `json:"connectionWasIdle,omitempty"`
	HTTP2Multiplexed    bool   `json:"http2Multiplexed,omitempty"`
}

func SetDartCallback(callback CallbackFunc) {
	callbackMu.Lock()
	dartCallback = callback
	callbackMu.Unlock()

	if callback == nil {
		releaseAllPendingRequests(Action{Type: "continue"})
	}
}

func ClearDartCallback() {
	SetDartCallback(nil)
	callbackWG.Wait()
}

func currentDartCallback() CallbackFunc {
	callbackMu.RLock()
	defer callbackMu.RUnlock()
	return dartCallback
}

func hasDartCallback() bool {
	return currentDartCallback() != nil
}

func acquireDartCallback() (CallbackFunc, bool) {
	callbackMu.RLock()
	defer callbackMu.RUnlock()
	if dartCallback == nil {
		return nil, false
	}
	callbackWG.Add(1)
	return dartCallback, true
}

func dispatchDartCallback(id int64, msgType string, payload string) bool {
	if !hasDartCallback() {
		return false
	}
	// Slow bridge consumers apply backpressure rather than spawning unlimited goroutines.
	dartCallbackSlots <- struct{}{}
	callback, ok := acquireDartCallback()
	if !ok {
		<-dartCallbackSlots
		return false
	}
	go func() {
		defer callbackWG.Done()
		defer func() { <-dartCallbackSlots }()
		callback(id, msgType, payload)
	}()
	return true
}

func SetRequestInterceptionEnabled(enabled bool) {
	requestInterceptionMu.Lock()
	requestInterceptionEnabled = enabled
	requestInterceptionMu.Unlock()
	log.Printf("[PROXY] Request interception enabled: %t", enabled)
	if !enabled {
		released := releaseAllPendingRequests(Action{Type: "continue"})
		if released > 0 {
			log.Printf("[PROXY] Released %d pending request(s) after disabling interception", released)
		}
	}
}

func isRequestInterceptionEnabled() bool {
	requestInterceptionMu.RLock()
	defer requestInterceptionMu.RUnlock()
	return requestInterceptionEnabled
}

// ============= Helper Detection Functions =============

// isSSERequest reports whether the request accepts SSE.
func isSSERequest(headers http.Header) bool {
	accept := strings.ToLower(headers.Get("Accept"))
	return strings.Contains(accept, "text/event-stream")
}

// isSSEResponse reports whether the response is an SSE stream.
func isSSEResponse(headers http.Header) bool {
	contentType := strings.ToLower(headers.Get("Content-Type"))
	return strings.Contains(contentType, "text/event-stream")
}

// isWebSocketUpgrade reports whether the request is a WebSocket upgrade.
func isWebSocketUpgrade(headers http.Header) bool {
	connection := strings.ToLower(headers.Get("Connection"))
	upgrade := strings.ToLower(headers.Get("Upgrade"))
	return strings.Contains(connection, "upgrade") && upgrade == "websocket"
}

// getTLSVersionString converts a TLS version constant into a label.
func getTLSVersionString(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return "Unknown"
	}
}

// extractTLSInfo converts the TLS state into the serialized TLSInfo model.
func extractTLSInfo(state *tls.ConnectionState) *TLSInfo {
	if state == nil {
		return nil
	}

	info := &TLSInfo{
		Protocol:       getTLSVersionString(state.Version),
		CipherSuite:    tls.CipherSuiteName(state.CipherSuite),
		ServerName:     state.ServerName,
		NegotiatedALPN: state.NegotiatedProtocol,
		SessionReused:  state.DidResume,
	}

	for _, c := range state.PeerCertificates {
		certInfo := CertInfo{
			Subject:      c.Subject.String(),
			Issuer:       c.Issuer.String(),
			NotBefore:    c.NotBefore.Format(time.RFC3339),
			NotAfter:     c.NotAfter.Format(time.RFC3339),
			SerialNumber: c.SerialNumber.String(),
			DNSNames:     c.DNSNames,
		}
		info.CertChain = append(info.CertChain, certInfo)
	}

	return info
}

// headersToMap converts http.Header into a single-value map using the first value for each header.
func headersToMap(h http.Header) map[string]string {
	m := make(map[string]string)
	for k, v := range h {
		if len(v) > 0 {
			m[k] = v[0]
		}
	}
	return m
}

func headersToEntries(h http.Header) []HeaderEntry {
	keys := make([]string, 0, len(h))
	for key := range h {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	entries := make([]HeaderEntry, 0, len(keys))
	for _, key := range keys {
		for _, value := range h.Values(key) {
			entries = append(entries, HeaderEntry{Name: key, Value: value})
		}
	}
	return entries
}

func resolveBodySize(rawBody []byte, contentLength int64) (int, bool) {
	bodySize := len(rawBody)
	if contentLength > 0 {
		if contentLength > maxPlatformInt() {
			return int(maxPlatformInt()), true
		}
		bodySize = int(contentLength)
	}
	return bodySize, bodySize > len(rawBody)
}

func maxPlatformInt() int64 {
	return int64(^uint(0) >> 1)
}

func captureBodyPreview(rawBody []byte, contentLength int64) (string, int, bool) {
	bodySize, bodyTruncated := resolveBodySize(rawBody, contentLength)
	preview := rawBody
	if len(preview) > maxCapturedBodyPreviewBytes {
		preview = preview[:maxCapturedBodyPreviewBytes]
		bodyTruncated = true
	}
	if bodySize > len(preview) {
		bodyTruncated = true
	}
	if len(preview) == 0 {
		return "", bodySize, bodyTruncated
	}
	return base64.StdEncoding.EncodeToString(preview), bodySize, bodyTruncated
}

func resolveRequestContentLength(req *proxy.Request) int64 {
	if req == nil {
		return -1
	}
	if raw := req.Raw(); raw != nil {
		return raw.ContentLength
	}
	return resolveHeaderContentLength(req.Header)
}

func resolveResponseContentLength(resp *proxy.Response) int64 {
	if resp == nil {
		return -1
	}
	return resolveHeaderContentLength(resp.Header)
}

func resolveHeaderContentLength(header http.Header) int64 {
	value := header.Get("Content-Length")
	if value == "" {
		return -1
	}
	contentLength, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return -1
	}
	return contentLength
}

func resolveActionBody(action Action) []byte {
	if action.BodyBase64 != "" {
		decoded, err := base64.StdEncoding.DecodeString(action.BodyBase64)
		if err != nil {
			log.Printf("[PROXY] bodyBase64 decode failed: %v", err)
			return []byte(action.Body)
		}
		return decoded
	}
	return []byte(action.Body)
}

func hasActionBody(action Action) bool {
	return action.Body != "" || action.BodyBase64 != ""
}

func selectBodyOps(ops []BodyOp, target string) []BodyOp {
	if len(ops) == 0 {
		return nil
	}
	selected := make([]BodyOp, 0, len(ops))
	for _, op := range ops {
		if op.Target == target {
			selected = append(selected, op)
		}
	}
	if len(selected) == 0 {
		return nil
	}
	return selected
}

func applyBodyOps(body []byte, ops []BodyOp) []byte {
	if len(ops) == 0 {
		return body
	}
	current := body
	for _, op := range ops {
		switch op.Op {
		case "set":
			current = []byte(op.Body)
		case "replace":
			if op.Find == "" {
				continue
			}
			replaced, ok := replaceBodyOp(current, op)
			if !ok {
				continue
			}
			current = replaced
		}
	}
	return current
}

func replaceBodyOp(body []byte, op BodyOp) ([]byte, bool) {
	if op.Regex {
		expression, err := regexp.Compile(op.Find)
		if err != nil {
			log.Printf("[PROXY] skipping body replace with invalid regex %q: %v", op.Find, err)
			return body, false
		}
		return []byte(expression.ReplaceAllString(string(body), op.Replace)), true
	}
	return []byte(strings.ReplaceAll(string(body), op.Find, op.Replace)), true
}

func applyResponseBodyOps(body []byte, header http.Header, ops []BodyOp) []byte {
	selected := selectBodyOps(ops, "response")
	if len(selected) == 0 {
		return body
	}
	next := applyBodyOps(body, selected)
	if header != nil {
		header.Set("Content-Length", strconv.Itoa(len(next)))
	}
	return next
}

func responseBodyOpsAllowed(meta *flowMetadata, resp *proxy.Response) bool {
	if meta == nil || resp == nil || len(meta.responseBodyOps) == 0 {
		return false
	}
	if meta.isSSE || meta.isWS || resp.StatusCode == http.StatusSwitchingProtocols {
		return false
	}
	if isSSEResponse(resp.Header) {
		return false
	}
	return true
}

func applyActionBodyToRequest(req requestAdapter, body []byte) {
	if req == nil {
		return
	}
	req.setBody(body)
	header := req.header()
	if header != nil {
		header.Set("Content-Length", strconv.Itoa(len(body)))
	}
}

func applyActionHeaders(header http.Header, headers map[string]string) {
	if header == nil {
		return
	}
	for key, value := range headers {
		header.Set(key, value)
	}
}

func removeActionHeaders(header http.Header, names []string) {
	if header == nil {
		return
	}
	for _, headerName := range names {
		header.Del(headerName)
	}
}

type requestAdapter interface {
	setBody([]byte)
	body() []byte
	header() http.Header
	setMethod(string)
	setURL(*url.URL)
	syncHost()
}

type mitmRequestAdapter struct {
	req *proxy.Request
}

func (a mitmRequestAdapter) setBody(body []byte) {
	a.req.Body = body
}

func (a mitmRequestAdapter) body() []byte {
	if a.req == nil {
		return nil
	}
	return a.req.Body
}

func (a mitmRequestAdapter) header() http.Header {
	return a.req.Header
}

func (a mitmRequestAdapter) setMethod(method string) {
	a.req.Method = method
}

func (a mitmRequestAdapter) setURL(nextURL *url.URL) {
	a.req.URL = nextURL
}

func (a mitmRequestAdapter) syncHost() {
}

type rawHTTPRequestAdapter struct {
	req *http.Request
}

func (a rawHTTPRequestAdapter) setBody(body []byte) {
	bodyCopy := append([]byte(nil), body...)
	a.req.Body = io.NopCloser(bytes.NewReader(bodyCopy))
	a.req.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(bodyCopy)), nil
	}
	a.req.ContentLength = int64(len(bodyCopy))
}

func (a rawHTTPRequestAdapter) body() []byte {
	if a.req == nil || a.req.Body == nil {
		return nil
	}
	data, err := io.ReadAll(a.req.Body)
	_ = a.req.Body.Close()
	if err != nil {
		log.Printf("[PROXY] failed to read request body for rewrite: %v", err)
	}
	return data
}

func (a rawHTTPRequestAdapter) header() http.Header {
	return a.req.Header
}

func (a rawHTTPRequestAdapter) setMethod(method string) {
	a.req.Method = method
}

func (a rawHTTPRequestAdapter) setURL(nextURL *url.URL) {
	a.req.URL = nextURL
}

func (a rawHTTPRequestAdapter) syncHost() {
	if a.req.URL != nil {
		a.req.Host = a.req.URL.Host
	}
}

func applyModifyActionToRequest(req requestAdapter, action Action) {
	if req == nil {
		return
	}
	if action.Method != "" {
		req.setMethod(action.Method)
	}
	if action.URL != "" {
		if u, err := url.Parse(action.URL); err == nil {
			req.setURL(u)
			req.syncHost()
		} else {
			log.Printf("[PROXY] invalid action URL %q: %v", action.URL, err)
		}
	}
	removeActionHeaders(req.header(), action.RemoveHeaders)
	if action.Headers != nil {
		applyActionHeaders(req.header(), action.Headers)
	}
	if hasActionBody(action) {
		applyActionBodyToRequest(req, resolveActionBody(action))
	}
	if requestOps := selectBodyOps(action.BodyOps, "request"); len(requestOps) > 0 {
		applyActionBodyToRequest(req, applyBodyOps(req.body(), requestOps))
	}
	req.syncHost()
}

func gatewayDeferredAction(action Action) Action {
	deferred := action
	deferred.Body = ""
	deferred.BodyBase64 = ""
	deferred.BodyOps = nil
	deferred.StatusCode = 0
	deferred.DelayMs = 0
	if hasActionBody(action) {
		if len(deferred.Headers) > 0 {
			headers := make(map[string]string, len(deferred.Headers))
			for name, value := range deferred.Headers {
				if strings.EqualFold(name, "Content-Length") {
					continue
				}
				headers[name] = value
			}
			deferred.Headers = headers
		}
		if len(deferred.RemoveHeaders) > 0 {
			removeHeaders := make([]string, 0, len(deferred.RemoveHeaders))
			for _, name := range deferred.RemoveHeaders {
				if strings.EqualFold(name, "Content-Length") {
					continue
				}
				removeHeaders = append(removeHeaders, name)
			}
			deferred.RemoveHeaders = removeHeaders
		}
	}
	return deferred
}

func normalizeMockStatusCode(statusCode int) int {
	if statusCode == 0 {
		return http.StatusOK
	}
	if statusCode < 100 || statusCode > 599 {
		log.Printf("[PROXY] invalid mock status code %d, using 200", statusCode)
		return http.StatusOK
	}
	return statusCode
}

func buildMockResponse(action Action) *proxy.Response {
	if action.DelayMs > 0 {
		time.Sleep(time.Duration(action.DelayMs) * time.Millisecond)
	}
	body := resolveActionBody(action)
	header := http.Header{}
	applyActionHeaders(header, action.Headers)
	if header.Get("Content-Type") == "" {
		header.Set("Content-Type", "text/plain")
	}
	header.Set("Content-Length", strconv.Itoa(len(body)))

	return &proxy.Response{
		StatusCode: normalizeMockStatusCode(action.StatusCode),
		Header:     header,
		Body:       body,
	}
}

func resolveClientAddress(conn net.Conn) (string, int) {
	if conn == nil || conn.RemoteAddr() == nil {
		return "", 0
	}

	address := conn.RemoteAddr().String()
	_, rawPort, err := net.SplitHostPort(address)
	if err != nil {
		return address, 0
	}

	port, err := net.LookupPort("tcp", rawPort)
	if err != nil {
		return address, 0
	}

	return address, port
}

// ============= go-mitmproxy Addon Implementation =============

// ForceSniffAddon is the ForceSniff go-mitmproxy addon.
// It intercepts requests and responses and forwards them to Flutter.
type ForceSniffAddon struct {
	proxy.BaseAddon

	// Per-flow request metadata stored for the response stage.
	flowMeta sync.Map // key: uuid.UUID (flow.Id), value: *flowMetadata
}

type flowMetadata struct {
	reqID                    int64
	startTime                time.Time
	isSSE                    bool
	isWS                     bool
	proto                    string // HTTP protocol version observed for the request.
	responseBodyOps          []BodyOp
	streamMessagesEmitted    bool
	streamResponseSize       int64
	streamResponseIncomplete bool
	sourceProvenance         map[string]any
}

// Request is called after the full request has been read.
func (a *ForceSniffAddon) Request(f *proxy.Flow) {
	startTime := time.Now()
	reqID := nextNativeEventID()

	req := f.Request
	reqURL := req.URL.String()

	if f.ConnContext != nil && f.ConnContext.ClientConn != nil && f.ConnContext.ClientConn.Conn != nil {
		remoteAddr := f.ConnContext.ClientConn.Conn.RemoteAddr().String()
		if !clientAllowed(remoteAddr) {
			log.Printf("[PROXY] rejected client %s because LAN access is not authorized", remoteAddr)
			f.Response = &proxy.Response{
				StatusCode: http.StatusForbidden,
				Header:     http.Header{"Content-Type": []string{"text/plain"}},
				Body:       []byte("ForceSniff proxy is loopback-only unless LAN access is explicitly enabled for this client."),
			}
			return
		}
	}

	log.Printf("[PROXY] received request: %s %s (Proto: %s)", req.Method, reqURL, req.Proto)

	// Detect request protocol features.
	isWS := isWebSocketUpgrade(req.Header)
	isSSE := isSSERequest(req.Header)
	protoVersion := req.Proto // Actual negotiated version such as HTTP/1.1 or HTTP/2.0.

	if isWS {
		log.Printf("[PROXY] detected WebSocket upgrade request: %s", reqURL)
	}
	if isSSE {
		log.Printf("[PROXY] detected SSE request: %s", reqURL)
	}

	sourceProvenance := flowRequestSourceProvenance(req, flowClientConn(f))

	// Persist request metadata for the response callback.
	meta := &flowMetadata{
		reqID:            reqID,
		startTime:        startTime,
		isSSE:            isSSE,
		isWS:             isWS,
		proto:            protoVersion,
		sourceProvenance: sourceProvenance,
	}
	a.flowMeta.Store(f.Id, meta)

	// Capture request headers preserving duplicates.
	headerEntries := headersToEntries(req.Header)

	bodyBase64, bodySize, bodyTruncated := captureBodyPreview(req.Body, resolveRequestContentLength(req))
	contentEncoding := req.Header.Get("Content-Encoding")
	clientAddress := ""
	clientPort := 0
	if f.ConnContext != nil && f.ConnContext.ClientConn != nil {
		clientAddress, clientPort = resolveClientAddress(f.ConnContext.ClientConn.Conn)
	}

	requestData := RequestData{
		ID:               reqID,
		Method:           req.Method,
		URL:              reqURL,
		HeaderEntries:    headerEntries,
		BodyBase64:       bodyBase64,
		BodySize:         bodySize,
		BodyTruncated:    bodyTruncated,
		ContentEncoding:  contentEncoding,
		Timestamp:        startTime,
		Host:             req.URL.Host,
		Path:             req.URL.Path,
		Query:            req.URL.RawQuery,
		Protocol:         req.URL.Scheme,
		ProtocolVersion:  protoVersion,
		IsWebSocket:      isWS,
		IsSSE:            isSSE,
		ClientAddress:    clientAddress,
		ClientPort:       clientPort,
		SourceProvenance: sourceProvenance,
	}
	req.Header.Set(forcesniffRequestIDHeader, fmt.Sprintf("%d", reqID))
	emitGRPCRequestStreamEvents(reqID, req.Header, req.URL.Path, req.Body)

	if currentDartCallback() != nil {
		jsonBytes, _ := json.Marshal(requestData)
		if !isRequestInterceptionEnabled() {
			if !dispatchDartCallback(reqID, "request_observe", string(jsonBytes)) {
				cacheRequestData(requestData)
			}
			return
		}

		ch := make(chan Action, 1)
		pendingRequests.Store(reqID, ch)

		// Notify Dart asynchronously.
		if !dispatchDartCallback(reqID, "request", string(jsonBytes)) {
			pendingRequests.Delete(reqID)
			cacheRequestData(requestData)
			return
		}

		action := waitForPendingActionWithContext(proxyRequestContext(req), reqID, ch, "request", pendingActionTimeout)
		log.Printf("[PROXY] received Dart action: %s", action.Type)
		switch action.Type {
		case "drop":
			// Return a synthetic rejection response immediately.
			f.Response = &proxy.Response{
				StatusCode: http.StatusForbidden,
				Header:     http.Header{"Content-Type": []string{"text/plain"}},
				Body:       []byte("Request dropped by ForceSniff"),
			}
			return
		case "mock":
			f.Response = buildMockResponse(action)
			return
		case "modify":
			if f.Stream && isGRPCHeader(req.Header) && (hasActionBody(action) || len(action.BodyOps) > 0) {
				f.Response = &proxy.Response{StatusCode: http.StatusNotImplemented, Header: http.Header{"Content-Type": {"text/plain"}}, Body: []byte("Body editing is unavailable for a streaming gRPC request; header controls remain available.")}
				return
			}
			applyModifyActionToRequest(mitmRequestAdapter{req: f.Request}, action)
			meta.responseBodyOps = selectBodyOps(action.BodyOps, "response")
			a.flowMeta.Store(f.Id, meta)
			if actionPayload, err := json.Marshal(gatewayDeferredAction(action)); err == nil {
				f.Request.Header.Set(forcesniffRequestActionHeader, string(actionPayload))
			}
		}
	} else {
		// Compatibility mode without callbacks stores the event in memory.
		cacheRequestData(requestData)
	}
}

// Response is called after the full response stage. Captured previews are
// bounded, but large downloads, long polling, and unknown-length responses can
// still delay this callback until go-mitmproxy completes response handling.
func (a *ForceSniffAddon) Response(f *proxy.Flow) {
	// Load the request metadata captured earlier for this flow.
	metaVal, ok := a.flowMeta.LoadAndDelete(f.Id)
	if !ok {
		log.Printf("[PROXY] missing flow metadata: %s", f.Id)
		return
	}
	meta := metaVal.(*flowMetadata)

	resp := f.Response
	if resp == nil {
		return
	}
	if responseBodyOpsAllowed(meta, resp) {
		if resp.Header == nil {
			resp.Header = make(http.Header)
		}
		resp.Body = applyResponseBodyOps(resp.Body, resp.Header, meta.responseBodyOps)
	}

	upstreamProtoVersion, upstreamTLSInfo, trafficPolicy, timing := popResponseMetadata(resp)

	log.Printf("[PROXY] received response: %d %s", resp.StatusCode, f.Request.URL.String())

	// Retain actual end-of-stream metadata without promoting wire trailers to headers.
	capturedHeader := resp.Header.Clone()
	for name, values := range resp.Trailer {
		capturedHeader[name] = append([]string(nil), values...)
	}

	// Capture response headers preserving duplicates.
	responseHeaderEntries := headersToEntries(capturedHeader)

	contentLength := resolveResponseContentLength(resp)
	if meta.streamResponseSize > contentLength {
		contentLength = meta.streamResponseSize
	}
	responseBodyBase64, responseBodySize, responseBodyTruncated := captureBodyPreview(resp.Body, contentLength)
	responseBodyTruncated = responseBodyTruncated || meta.streamResponseIncomplete
	responseContentEncoding := resp.Header.Get("Content-Encoding")

	// Detect SSE responses.
	isSSEResp := isSSEResponse(resp.Header)
	if isSSEResp {
		log.Printf("[PROXY] detected SSE response: %s", f.Request.URL.String())
	}

	// Detect WebSocket upgrade responses.
	isWSResp := resp.StatusCode == http.StatusSwitchingProtocols
	if isWSResp {
		log.Printf("[PROXY] detected WebSocket upgrade response (101): %s", f.Request.URL.String())
	}

	// Use the actual negotiated HTTP version when it is available.
	// go-mitmproxy exposes the negotiated version on Flow.Request.Proto.
	protoVersion := meta.proto
	if upstreamProtoVersion != "" {
		protoVersion = upstreamProtoVersion
	}

	// Extract TLS details for the upstream connection, then overlay the
	// client fingerprints captured from the inbound ClientHello.
	tlsInfo := upstreamTLSInfo
	if f.ConnContext != nil && f.ConnContext.ServerConn != nil {
		if tlsState := f.ConnContext.ServerConn.TlsState(); tlsState != nil {
			if tlsInfo == nil {
				tlsInfo = extractTLSInfo(tlsState)
				log.Printf("[PROXY] TLS details: %s, %s", tlsInfo.Protocol, tlsInfo.CipherSuite)
			} else {
				if tlsInfo.NegotiatedALPN == "" {
					tlsInfo.NegotiatedALPN = tlsState.NegotiatedProtocol
				}
				if !tlsInfo.SessionReused {
					tlsInfo.SessionReused = tlsState.DidResume
				}
			}
		}
	}
	if f.ConnContext != nil && f.ConnContext.ClientConn != nil {
		tlsInfo = attachInboundTLSFingerprint(tlsInfo, f.ConnContext.ClientConn.Conn)
		if tlsInfo != nil && tlsInfo.NegotiatedALPN == "" {
			if proto := strings.TrimSpace(f.ConnContext.ClientConn.NegotiatedProtocol); proto != "" {
				tlsInfo.NegotiatedALPN = proto
			}
		}
	}

	completedAt := time.Now()
	durationMs := completedAt.Sub(meta.startTime).Milliseconds()
	timing = completeResponseTiming(timing, durationMs, completedAt, protoVersion)

	var responseProvenance map[string]any
	if meta.sourceProvenance != nil {
		responseProvenance = responseSourceProvenance(meta.sourceProvenance, resp.StatusCode)
	}

	responseData := ResponseData{
		RequestID:        meta.reqID,
		StatusCode:       resp.StatusCode,
		HeaderEntries:    responseHeaderEntries,
		BodyBase64:       responseBodyBase64,
		BodySize:         responseBodySize,
		BodyTruncated:    responseBodyTruncated,
		ContentEncoding:  responseContentEncoding,
		Duration:         durationMs,
		ProtocolVersion:  protoVersion,
		IsWebSocket:      meta.isWS || isWSResp,
		IsSSE:            meta.isSSE || isSSEResp,
		TLSInfo:          tlsInfo,
		TrafficPolicy:    trafficPolicy,
		Timing:           timing,
		Timestamp:        completedAt,
		SourceProvenance: responseProvenance,
	}
	if !meta.streamMessagesEmitted {
		emitGRPCResponseStreamEvents(meta.reqID, resp.StatusCode, capturedHeader, resp.Body)
	} else if len(resp.Trailer) > 0 {
		emitGRPCMetadata(meta.reqID, "trailer", capturedHeader, resp.StatusCode, "", "", true)
	}

	if currentDartCallback() != nil {
		jsonBytes, _ := json.Marshal(responseData)
		if !isRequestInterceptionEnabled() || meta.streamMessagesEmitted {
			messageType := "response"
			if meta.streamMessagesEmitted {
				messageType = "response_observe"
			}
			if !dispatchDartCallback(meta.reqID, messageType, string(jsonBytes)) {
				cacheResponseData(responseData)
			}
			return
		}

		// Response runs before the buffered body is written to the client, so
		// waiting here is what makes a conditional response breakpoint pause.
		ch := make(chan Action, 1)
		pendingRequests.Store(meta.reqID, ch)
		if !dispatchDartCallback(meta.reqID, "response", string(jsonBytes)) {
			pendingRequests.Delete(meta.reqID)
			cacheResponseData(responseData)
			return
		}
		applyResponseAction(f, waitForPendingActionWithContext(proxyRequestContext(f.Request), meta.reqID, ch, "response", pendingActionTimeout))
		return
	}
	cacheResponseData(responseData)
}

func applyResponseAction(f *proxy.Flow, action Action) {
	if f == nil || f.Response == nil || action.Type == "" || action.Type == "continue" {
		return
	}
	switch action.Type {
	case "drop":
		f.Response = &proxy.Response{
			StatusCode: http.StatusForbidden,
			Header:     http.Header{"Content-Type": []string{"text/plain"}},
			Body:       []byte("Response dropped by ForceSniff"),
		}
	case "modify", "mock":
		if action.StatusCode >= 100 && action.StatusCode <= 599 {
			f.Response.StatusCode = action.StatusCode
		}
		if f.Response.Header == nil {
			f.Response.Header = make(http.Header)
		}
		removeActionHeaders(f.Response.Header, action.RemoveHeaders)
		if action.Headers != nil {
			applyActionHeaders(f.Response.Header, action.Headers)
		}
		if hasActionBody(action) {
			body := resolveActionBody(action)
			f.Response.Body = body
			f.Response.Header.Set("Content-Length", strconv.Itoa(len(body)))
		}
	}
}

func completeResponseTiming(timing *RequestTiming, totalMs int64, completedAt time.Time, protocol string) *RequestTiming {
	if timing == nil {
		timing = &RequestTiming{}
	}
	timing.TotalMs = &totalMs
	if timing.Protocol == "" {
		timing.Protocol = protocol
	}
	if timing.DownloadMs == nil && timing.FirstResponseByteAt != "" {
		if firstByteAt, err := time.Parse(time.RFC3339Nano, timing.FirstResponseByteAt); err == nil {
			downloadMs := completedAt.Sub(firstByteAt).Milliseconds()
			if downloadMs >= 0 {
				timing.DownloadMs = &downloadMs
			}
		}
	}
	return timing
}

// ============= SSL Bypass =============

// SetSSLBypass updates the list of SSL bypass domains.
func SetSSLBypass(domainsJSON string) error {
	var domains []string
	if err := json.Unmarshal([]byte(domainsJSON), &domains); err != nil {
		return err
	}
	normalizedDomains := make([]string, 0, len(domains))
	seen := make(map[string]struct{}, len(domains))
	for _, domain := range domains {
		normalizedDomain := normalizeBypassHost(domain)
		if normalizedDomain == "" {
			continue
		}
		normalizedDomain = strings.TrimPrefix(normalizedDomain, "*.")
		if normalizedDomain == "" || normalizedDomain == "*" {
			continue
		}
		if _, exists := seen[normalizedDomain]; exists {
			continue
		}
		seen[normalizedDomain] = struct{}{}
		normalizedDomains = append(normalizedDomains, normalizedDomain)
	}
	sslBypassMutex.Lock()
	sslBypassList = normalizedDomains
	sslBypassMutex.Unlock()
	log.Printf("[PROXY] SSL bypass list updated: %v", normalizedDomains)
	return nil
}

// shouldBypassSSL reports whether the host should bypass HTTPS interception.
func shouldBypassSSL(host string) bool {
	sslBypassMutex.RLock()
	defer sslBypassMutex.RUnlock()

	h := normalizeBypassHost(host)
	if h == "" {
		return false
	}

	for _, domain := range sslBypassList {
		normalizedDomain := normalizeBypassHost(domain)
		if normalizedDomain == "" {
			continue
		}
		if matchesSSLBypassHost(h, normalizedDomain) {
			return true
		}
	}
	return false
}

func matchesSSLBypassHost(host, domain string) bool {
	return domain != "" && (host == domain || strings.HasSuffix(host, "."+domain))
}

func normalizeBypassHost(value string) string {
	normalized := strings.TrimSpace(strings.ToLower(value))
	if normalized == "" {
		return ""
	}

	if host, _, err := net.SplitHostPort(normalized); err == nil {
		normalized = host
	}

	normalized = strings.TrimPrefix(normalized, "[")
	normalized = strings.TrimSuffix(normalized, "]")
	normalized = strings.TrimSuffix(normalized, ".")
	return normalized
}

// SetUpstreamProxy updates the explicit upstream proxy URL.
func SetUpstreamProxy(proxyURL string) {
	upstreamProxyMutex.Lock()
	upstreamProxyURL = proxyURL
	upstreamProxyMutex.Unlock()
	if proxyURL != "" {
		log.Printf("[PROXY] upstream proxy configured")
	} else {
		log.Printf("[PROXY] upstream proxy cleared")
	}
}

// SetUpstreamProxyBypass replaces the user bypass patterns.
// Patterns are trimmed, lowercased, and empty entries are dropped.
// localhost, 127.0.0.1, ::1, and *.localhost are always bypassed and are not stored here.
func SetUpstreamProxyBypass(listJSON string) error {
	var patterns []string
	if err := json.Unmarshal([]byte(listJSON), &patterns); err != nil {
		return err
	}
	normalized := normalizeUpstreamBypassPatterns(patterns)
	upstreamProxyBypassMutex.Lock()
	upstreamProxyBypassList = normalized
	upstreamProxyBypassMutex.Unlock()
	log.Printf("[PROXY] upstream proxy bypass list updated: %v", normalized)
	return nil
}

func normalizeUpstreamBypassPatterns(patterns []string) []string {
	normalized := make([]string, 0, len(patterns))
	seen := make(map[string]struct{}, len(patterns))
	for _, pattern := range patterns {
		value := normalizeUpstreamBypassPattern(pattern)
		if value == "" {
			continue
		}
		if _, exists := seen[value]; exists {
			continue
		}
		seen[value] = struct{}{}
		normalized = append(normalized, value)
	}
	return normalized
}

func normalizeUpstreamBypassPattern(value string) string {
	pattern := strings.TrimSpace(strings.ToLower(value))
	if pattern == "" {
		return ""
	}
	if pattern == "*" {
		return "*"
	}
	wildcard := false
	if strings.HasPrefix(pattern, "*.") {
		wildcard = true
		pattern = strings.TrimPrefix(pattern, "*.")
	}
	pattern = normalizeUpstreamHost(pattern)
	if pattern == "" {
		return ""
	}
	if wildcard {
		return "*." + pattern
	}
	return pattern
}

func normalizeUpstreamHost(value string) string {
	normalized := strings.TrimSpace(strings.ToLower(value))
	if normalized == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(normalized); err == nil {
		normalized = host
	}
	normalized = strings.TrimPrefix(normalized, "[")
	normalized = strings.TrimSuffix(normalized, "]")
	normalized = strings.TrimSuffix(normalized, ".")
	return normalized
}

func currentUpstreamBypassPatterns() []string {
	upstreamProxyBypassMutex.RLock()
	defer upstreamProxyBypassMutex.RUnlock()
	patterns := make([]string, len(upstreamProxyBypassList))
	copy(patterns, upstreamProxyBypassList)
	return patterns
}

func hostBypassesUpstreamProxy(host string) bool {
	normalized := normalizeUpstreamHost(host)
	if normalized == "" {
		return false
	}
	if isBuiltinUpstreamBypass(normalized) {
		return true
	}
	for _, pattern := range currentUpstreamBypassPatterns() {
		if upstreamHostMatchesPattern(normalized, pattern) {
			return true
		}
	}
	return false
}

func isBuiltinUpstreamBypass(host string) bool {
	switch host {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return host == "localhost" || strings.HasSuffix(host, ".localhost")
	}
}

func upstreamHostMatchesPattern(host, pattern string) bool {
	if pattern == "*" {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := strings.TrimPrefix(pattern, "*.")
		if suffix == "" {
			return false
		}
		return host == suffix || strings.HasSuffix(host, "."+suffix)
	}
	return host == pattern
}

// SetCACertificatePath validates and stores the CA paths for proxy startup.
func SetCACertificatePath(certFile, keyFile string) error {
	certFile = strings.TrimSpace(certFile)
	keyFile = strings.TrimSpace(keyFile)
	if certFile == "" || keyFile == "" {
		return fmt.Errorf("certificate and key paths are required")
	}
	if _, err := NewForceSniffCA(certFile, keyFile); err != nil {
		return err
	}
	customCertPathMu.Lock()
	customCertPath = certFile
	customKeyPath = keyFile
	customCertPathMu.Unlock()
	log.Printf("[PROXY] CA certificate paths stored: cert=%s, key=%s", certFile, keyFile)
	return nil
}

func currentCACertificatePath() (string, string) {
	customCertPathMu.RLock()
	defer customCertPathMu.RUnlock()
	return customCertPath, customKeyPath
}

// ============= Custom CA Implementation (File-Backed) =============

// ForceSniffCA implements cert.CA using certificate files provided by ForceSniff.
type ForceSniffCA struct {
	privateKey *rsa.PrivateKey
	rootCert   *x509.Certificate
	cache      *lru.Cache
	group      *singleflight.Group
	cacheMu    sync.Mutex
}

// NewForceSniffCA creates a CA from PEM-encoded certificate and key files.
func NewForceSniffCA(certPath, keyPath string) (cert.CA, error) {
	certData, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read certificate file: %w", err)
	}
	keyData, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read private key file: %w", err)
	}

	// Parse the private key.
	keyBlock, _ := pem.Decode(keyData)
	if keyBlock == nil {
		return nil, fmt.Errorf("private key file does not contain PEM data")
	}

	var privateKey *rsa.PrivateKey
	// Try PKCS8 first.
	key, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		// Fall back to PKCS1.
		privateKey, err = x509.ParsePKCS1PrivateKey(keyBlock.Bytes)
		if err != nil {
			return nil, fmt.Errorf("failed to parse private key: %w", err)
		}
	} else {
		var ok bool
		privateKey, ok = key.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("unsupported private key type (expected RSA)")
		}
	}

	// Parse the root certificate.
	certBlock, _ := pem.Decode(certData)
	if certBlock == nil {
		return nil, fmt.Errorf("certificate file does not contain PEM data")
	}
	rootCert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate: %w", err)
	}
	if !rootCert.IsCA {
		return nil, fmt.Errorf("certificate is not a CA certificate")
	}
	if rootCert.PublicKeyAlgorithm != x509.RSA {
		return nil, fmt.Errorf("unsupported certificate public key type (expected RSA)")
	}
	if publicKey, ok := rootCert.PublicKey.(*rsa.PublicKey); !ok || publicKey.N.Cmp(privateKey.N) != 0 || publicKey.E != privateKey.E {
		return nil, fmt.Errorf("certificate and private key do not match")
	}

	return &ForceSniffCA{
		privateKey: privateKey,
		rootCert:   rootCert,
		cache:      lru.New(100),
		group:      new(singleflight.Group),
	}, nil
}

func (ca *ForceSniffCA) GetRootCA() *x509.Certificate {
	return ca.rootCert
}

func (ca *ForceSniffCA) GetCert(commonName string) (*tls.Certificate, error) {
	profile := buildLeafCertificateProfile(commonName)

	ca.cacheMu.Lock()
	if val, ok := ca.cache.Get(profile.CacheKey); ok {
		ca.cacheMu.Unlock()
		return val.(*tls.Certificate), nil
	}
	ca.cacheMu.Unlock()

	val, err := ca.group.Do(profile.CacheKey, func() (interface{}, error) {
		cert, err := ca.dummyCert(profile)
		if err == nil {
			ca.cacheMu.Lock()
			ca.cache.Add(profile.CacheKey, cert)
			ca.cacheMu.Unlock()
		}
		return cert, err
	})
	if err != nil {
		return nil, err
	}
	return val.(*tls.Certificate), nil
}

type leafCertificateProfile struct {
	CommonName  string
	CacheKey    string
	DNSNames    []string
	IPAddresses []net.IP
}

func buildLeafCertificateProfile(commonName string) leafCertificateProfile {
	trimmedCommonName := strings.TrimSpace(commonName)
	ipCandidate := strings.TrimPrefix(trimmedCommonName, "[")
	ipCandidate = strings.TrimSuffix(ipCandidate, "]")
	if ip := net.ParseIP(ipCandidate); ip != nil {
		ipText := ip.String()
		return leafCertificateProfile{
			CommonName:  ipText,
			CacheKey:    "ip:" + ipText + "|san:ip:" + ipText,
			IPAddresses: []net.IP{ip},
		}
	}

	normalizedDNSName := strings.TrimSuffix(strings.ToLower(trimmedCommonName), ".")
	if normalizedDNSName == "" {
		normalizedDNSName = trimmedCommonName
	}

	return leafCertificateProfile{
		CommonName: normalizedDNSName,
		CacheKey:   "dns:" + normalizedDNSName + "|san:dns:" + normalizedDNSName,
		DNSNames:   []string{normalizedDNSName},
	}
}

func (ca *ForceSniffCA) dummyCert(profile leafCertificateProfile) (*tls.Certificate, error) {
	serialNumber, err := randomCertificateSerialNumber()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:       serialNumber,
		Subject:            x509.Certificate{}.Subject, // Start from an empty subject before assigning fields.
		NotBefore:          now.Add(-time.Hour * 48),
		NotAfter:           now.Add(time.Hour * 24 * 365),
		SignatureAlgorithm: x509.SHA256WithRSA,
		KeyUsage:           x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	template.Subject.CommonName = profile.CommonName
	template.Subject.Organization = []string{"ForceSniff Proxy"}
	template.DNSNames = profile.DNSNames
	template.IPAddresses = profile.IPAddresses

	certBytes, err := x509.CreateCertificate(rand.Reader, template, ca.rootCert, &ca.privateKey.PublicKey, ca.privateKey)
	if err != nil {
		return nil, err
	}

	return &tls.Certificate{
		Certificate: [][]byte{certBytes},
		PrivateKey:  ca.privateKey,
	}, nil
}

func randomCertificateSerialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if serialNumber.Sign() <= 0 {
		return big.NewInt(1), nil
	}
	return serialNumber, nil
}

// ResumeRequest resumes a previously suspended request.
func ResumeRequest(id int64, actionJSON string) {
	var action Action
	if err := json.Unmarshal([]byte(actionJSON), &action); err != nil {
		log.Printf("[PROXY] failed to parse Action JSON: %v", err)
		action = Action{Type: "continue"}
	}

	if !completePendingRequest(id, action) {
		log.Printf("[PROXY] pending request ID not found: %d", id)
	}
}

func completePendingRequest(id int64, action Action) bool {
	pendingActionMu.Lock()
	defer pendingActionMu.Unlock()
	var ch interface{}
	var ok bool
	if action.Type == "hold" {
		ch, ok = pendingRequests.Load(id)
	} else {
		ch, ok = pendingRequests.LoadAndDelete(id)
	}
	if !ok {
		return false
	}

	requestCh := ch.(chan Action)
	if action.Type != "hold" {
		// A final action replaces a queued hold update. Otherwise an immediate
		// user action or proxy shutdown could disappear behind the handshake.
		select {
		case <-requestCh:
		default:
		}
	}
	select {
	case requestCh <- action:
		return true
	default:
		return false
	}
}

func proxyRequestContext(request *proxy.Request) context.Context {
	if request != nil && request.Raw() != nil {
		return request.Raw().Context()
	}
	return context.Background()
}

func waitForPendingAction(id int64, ch <-chan Action, description string) Action {
	return waitForPendingActionWithContext(context.Background(), id, ch, description, pendingActionTimeout)
}

func waitForPendingActionWithContext(ctx context.Context, id int64, ch <-chan Action, description string, timeout time.Duration) (result Action) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	defer pendingRequests.Delete(id)
	reason := "action"
	defer func() {
		payload, _ := json.Marshal(map[string]string{"phase": description, "action": result.Type, "reason": reason})
		dispatchDartCallback(id, "pending_complete", string(payload))
	}()
	fallback := Action{Type: "continue"}
	for {
		select {
		case action := <-ch:
			if action.Type != "hold" {
				return action
			}
			// Dart starts its deadline after rule evaluation. The bridge margin
			// lets its action arrive first; native fallback enforces the same policy.
			if action.TimeoutMs < 1 || action.TimeoutMs > 120000 {
				continue
			}
			if action.TimeoutAction == "drop" {
				fallback.Type = "drop"
			} else {
				fallback.Type = "continue"
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(time.Duration(action.TimeoutMs)*time.Millisecond + time.Second)
		case <-ctx.Done():
			reason = "cancelled"
			return Action{Type: "drop"}
		case <-timer.C:
			reason = "timeout"
			log.Printf("[PROXY] timed out waiting for %s action: %s", description, fallback.Type)
			return fallback
		}
	}
}

func releaseAllPendingRequests(action Action) int {
	released := 0
	pendingRequests.Range(func(key, value interface{}) bool {
		id, ok := key.(int64)
		if !ok {
			pendingRequests.Delete(key)
			return true
		}
		if completePendingRequest(id, action) {
			released++
		}
		return true
	})
	return released
}

// ============= Proxy Server Lifecycle =============

type proxyListenPolicy struct {
	AllowLan       bool     `json:"allowLan"`
	BindHost       string   `json:"bindHost"`
	AllowedClients []string `json:"allowedClients"`
	ExpiresAt      string   `json:"expiresAt"`
}

var (
	listenPolicyMu         sync.RWMutex
	listenPolicy           = proxyListenPolicy{BindHost: "127.0.0.1"}
	listenPolicyTimer      *time.Timer
	proxyClientMu          sync.Mutex
	proxyClientConnections = make(map[net.Conn]struct{})
)

func setProxyListenPolicy(raw string) error {
	policy := proxyListenPolicy{BindHost: "127.0.0.1"}
	if strings.TrimSpace(raw) != "" {
		if err := json.Unmarshal([]byte(raw), &policy); err != nil {
			return fmt.Errorf("invalid proxy listen policy: %w", err)
		}
	}
	if !policy.AllowLan {
		policy.BindHost = "127.0.0.1"
		policy.AllowedClients = nil
		policy.ExpiresAt = ""
	} else {
		policy.BindHost = strings.TrimSpace(policy.BindHost)
		if strings.TrimSpace(policy.BindHost) == "" || len(policy.AllowedClients) == 0 || strings.TrimSpace(policy.ExpiresAt) == "" {
			return fmt.Errorf("LAN proxy access requires a bind host, allowlist, and expiry")
		}
		if net.ParseIP(policy.BindHost) == nil {
			return fmt.Errorf("LAN proxy bind host must be an IP address")
		}
		policy.BindHost = net.ParseIP(policy.BindHost).String()
		for i, client := range policy.AllowedClients {
			ip := net.ParseIP(strings.TrimSpace(client))
			if ip == nil {
				return fmt.Errorf("LAN proxy allowlist entries must be IP addresses")
			}
			policy.AllowedClients[i] = ip.String()
		}
		if _, err := time.Parse(time.RFC3339, policy.ExpiresAt); err != nil {
			return fmt.Errorf("LAN proxy expiry must be RFC3339: %w", err)
		}
	}
	listenPolicyMu.Lock()
	if listenPolicyTimer != nil {
		listenPolicyTimer.Stop()
		listenPolicyTimer = nil
	}
	listenPolicy = policy
	if policy.AllowLan {
		expiresAt, _ := time.Parse(time.RFC3339, policy.ExpiresAt)
		listenPolicyTimer = time.AfterFunc(time.Until(expiresAt), closeUnauthorizedProxyClients)
	}
	listenPolicyMu.Unlock()
	closeUnauthorizedProxyClients()
	return nil
}

func closeUnauthorizedProxyClients() {
	proxyClientMu.Lock()
	connections := make([]net.Conn, 0, len(proxyClientConnections))
	for conn := range proxyClientConnections {
		connections = append(connections, conn)
	}
	proxyClientMu.Unlock()
	for _, conn := range connections {
		if !clientAllowed(conn.RemoteAddr().String()) {
			_ = conn.Close()
		}
	}
}

func (a *ForceSniffAddon) ClientConnected(client *proxy.ClientConn) {
	if client != nil && client.Conn != nil {
		installInboundClientHelloTap(client.Conn)
	}
	proxyClientMu.Lock()
	proxyClientConnections[client.Conn] = struct{}{}
	proxyClientMu.Unlock()
	if client != nil && client.Conn != nil {
		primeProcessCache(client.Conn.RemoteAddr())
	}
	if !clientAllowed(client.Conn.RemoteAddr().String()) {
		_ = client.Conn.Close()
	}
}

func (a *ForceSniffAddon) ClientDisconnected(client *proxy.ClientConn) {
	if client != nil {
		forgetInboundClientHello(client.Conn)
	}
	proxyClientMu.Lock()
	delete(proxyClientConnections, client.Conn)
	proxyClientMu.Unlock()
}

func currentListenPolicy() proxyListenPolicy {
	listenPolicyMu.RLock()
	defer listenPolicyMu.RUnlock()
	return listenPolicy
}

func listenAddress(port int) string {
	policy := currentListenPolicy()
	host := "127.0.0.1"
	if policy.AllowLan && !listenPolicyExpired(policy) {
		host = strings.TrimSpace(policy.BindHost)
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func listenPolicyExpired(policy proxyListenPolicy) bool {
	if strings.TrimSpace(policy.ExpiresAt) == "" {
		return true
	}
	expiresAt, err := time.Parse(time.RFC3339, policy.ExpiresAt)
	if err != nil {
		return true
	}
	return !time.Now().Before(expiresAt)
}

func clientAllowed(remoteAddr string) bool {
	host := remoteAddr
	if parsedHost, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = parsedHost
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			return true
		}
		host = ip.String()
	}
	policy := currentListenPolicy()
	if !policy.AllowLan || listenPolicyExpired(policy) {
		return false
	}
	for _, allowed := range policy.AllowedClients {
		if strings.TrimSpace(allowed) == host {
			return true
		}
	}
	return false
}

func StartProxyServer(port int) error {
	proxyMu.Lock()
	defer proxyMu.Unlock()

	log.Printf("[PROXY] starting go-mitmproxy proxy server on port %d", port)

	if mitmProxy != nil {
		return fmt.Errorf("proxy server is already running")
	}

	if err := ensurePortAvailable(port); err != nil {
		return err
	}

	// Initialize compatibility caches.
	cacheMutex.Lock()
	requestCache = make([]RequestData, 0, legacyCacheLimit)
	responseCache = make([]ResponseData, 0, legacyCacheLimit)
	cacheMutex.Unlock()

	gatewayAddress, err := runtimeProxyGateway.start()
	if err != nil {
		return err
	}

	opts := &proxy.Options{
		Addr:              listenAddress(port),
		StreamLargeBodies: streamLargeBodiesThresholdBytes,
		SslInsecure:       true,
		Upstream:          gatewayAddress,
	}

	// Configure the custom CA, when provided.
	certPath, keyPath := currentCACertificatePath()
	if certPath != "" {
		cPath := certPath
		kPath := keyPath
		opts.NewCaFunc = func() (cert.CA, error) {
			return NewForceSniffCA(cPath, kPath)
		}
	}

	// The explicit upstream proxy, if configured, is applied by the runtime gateway.
	upstreamProxyMutex.RLock()
	if upstreamProxyURL != "" {
		log.Printf("[PROXY] runtime gateway will chain an explicit upstream proxy")
	}
	upstreamProxyMutex.RUnlock()

	p, err := proxy.NewProxy(opts)
	if err != nil {
		runtimeProxyGateway.stop()
		return fmt.Errorf("failed to create proxy instance: %w", err)
	}

	// Configure SSL bypass rules.
	// Authenticate at the entry point, before CONNECT can bypass Request hooks.
	p.SetAuthProxy(authorizeProxyClient)
	p.SetShouldInterceptRule(func(req *http.Request) bool {
		if shouldBypassSSL(req.Host) {
			return false
		}
		return processAllowsMitm(req)
	})

	// Register the ForceSniff addon.
	p.AddAddon(&ForceSniffAddon{})

	mitmProxy = p

	startupErr := make(chan error, 1)
	go func() {
		if err := p.Start(); err != nil {
			log.Printf("[PROXY] proxy server error: %v", err)
			startupErr <- err
			return
		}
		startupErr <- nil
	}()

	if err := waitForProxyReady(port, startupErr); err != nil {
		p.Close()
		mitmProxy = nil
		runtimeProxyGateway.stop()
		return err
	}

	log.Printf("[PROXY] go-mitmproxy proxy server started on port %d (HTTP/2 supported)", port)
	noteProxyListening(port)
	return nil
}

func ensurePortAvailable(port int) error {
	if port <= 0 || port > 65535 {
		return fmt.Errorf("proxy port %d is outside the valid TCP port range", port)
	}
	listener, err := net.Listen("tcp", listenAddress(port))
	if err != nil {
		return fmt.Errorf("proxy port %d is not available: %w", port, err)
	}
	return listener.Close()
}

func waitForProxyReady(port int, startupErr <-chan error) error {
	deadline := time.After(3 * time.Second)
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	address := proxyHealthAddress(port)
	for {
		select {
		case err := <-startupErr:
			if err != nil {
				return fmt.Errorf("proxy server failed during startup: %w", err)
			}
			return fmt.Errorf("proxy server stopped before becoming ready")
		case <-deadline:
			return fmt.Errorf("proxy server did not listen on %s before timeout", address)
		case <-ticker.C:
			conn, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
			if err == nil {
				_ = conn.Close()
				return nil
			}
		}
	}
}

func authorizeProxyClient(_ http.ResponseWriter, req *http.Request) (bool, error) {
	if !clientAllowed(req.RemoteAddr) {
		return false, fmt.Errorf("proxy client is not authorized for LAN access")
	}
	return true, nil
}

func proxyHealthAddress(port int) string {
	address := listenAddress(port)
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return address
	}
	if host == "0.0.0.0" {
		host = "127.0.0.1"
	} else if host == "::" {
		host = "::1"
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func StopProxyServer() {
	proxyMu.Lock()
	defer proxyMu.Unlock()

	released := releaseAllPendingRequests(Action{Type: "continue"})
	if released > 0 {
		log.Printf("[PROXY] Released %d pending request(s) during shutdown", released)
	}

	if mitmProxy != nil {
		mitmProxy.Close()
		mitmProxy = nil
		log.Printf("[PROXY] proxy server stopped")
	}
	portForwardManager.stopAll()
	runtimeProxyGateway.stop()
	noteProxyStopped()
}

// ============= Legacy Cache Accessors (Compatibility) =============

func cacheRequestData(request RequestData) {
	cacheMutex.Lock()
	defer cacheMutex.Unlock()
	if len(requestCache) >= legacyCacheLimit {
		requestCache = requestCache[1:]
	}
	requestCache = append(requestCache, request)
}

func cacheResponseData(response ResponseData) {
	cacheMutex.Lock()
	defer cacheMutex.Unlock()
	if len(responseCache) >= legacyCacheLimit {
		responseCache = responseCache[1:]
	}
	responseCache = append(responseCache, response)
}

func GetNextRequestData() []byte {
	cacheMutex.Lock()
	defer cacheMutex.Unlock()

	if len(requestCache) == 0 {
		return nil
	}

	request := requestCache[0]
	requestCache = requestCache[1:]

	data, err := json.Marshal(request)
	if err != nil {
		log.Printf("[PROXY] failed to serialize request data: %v", err)
		return nil
	}

	return data
}

func GetNextResponseData() []byte {
	cacheMutex.Lock()
	defer cacheMutex.Unlock()

	if len(responseCache) == 0 {
		return nil
	}

	response := responseCache[0]
	responseCache = responseCache[1:]

	data, err := json.Marshal(response)
	if err != nil {
		log.Printf("[PROXY] failed to serialize response data: %v", err)
		return nil
	}

	return data
}

func main() {
	if err := StartProxyServer(8880); err != nil {
		log.Printf("[PROXY] failed to start proxy server: %v", err)
	}
	select {}
}
