package mitm

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lqqyt2423/go-mitmproxy/cert"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
)

// RuntimeEventSink accepts an event synchronously without retaining any caller memory.
type RuntimeEventSink func(id int64, kind string, payload string) bool

// RuntimeBodyEventSink can take ownership of a copy of a captured body while
// it observes the event's bounded preview.
type RuntimeBodyEventSink func(id int64, kind string, payload string, capturedBody []byte) bool

// RuntimeStreamEventSink retains the stream body only on successful enqueue.
type RuntimeStreamEventSink func(id int64, kind string, payload []byte, body *CapturedStreamBody) bool

type runtimeEventConsumer struct {
	streamSink RuntimeStreamEventSink
	binary bool
	sink   RuntimeBodyEventSink
	active sync.WaitGroup
}

type runtimeEventConsumerKey struct{}

var (
	mitmProxy *proxy.Proxy
	proxyMu   sync.Mutex

	eventSink         *runtimeEventConsumer
	eventSinkMu       sync.RWMutex
	eventSinkUpdateMu sync.Mutex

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
)

const (
	pendingActionTimeout = 30 * time.Second
)

// Action describes the action returned from Dart.
type Action struct {
	PreparedResponse *Action             `json:"preparedResponse,omitempty"`
	TimeoutMs        int                 `json:"timeoutMs,omitempty"`
	TimeoutAction    string              `json:"timeoutAction,omitempty"`
	Type             string              `json:"type"` // "continue", "drop", "modify", "mock"
	Headers          map[string]string   `json:"headers,omitempty"`
	HeaderValues     map[string][]string `json:"headerValues,omitempty"`
	RemoveHeaders    []string            `json:"removeHeaders,omitempty"`
	Body             string              `json:"body,omitempty"`
	BodyBase64       string              `json:"bodyBase64,omitempty"`
	ReplaceBody      bool                `json:"replaceBody,omitempty"`
	StripBody        bool                `json:"stripBody,omitempty"`
	Method           string              `json:"method,omitempty"`
	URL              string              `json:"url,omitempty"`
	StatusCode       int                 `json:"statusCode,omitempty"`
	DelayMs          int                 `json:"delayMs,omitempty"`
	BodyOps          []BodyOp            `json:"bodyOps,omitempty"`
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
	policyEventMetadata
	ID                  int64                         `json:"id"`
	Method              string                        `json:"method"`
	URL                 string                        `json:"url"`
	Headers             map[string]string             `json:"headers,omitempty"`
	HeaderEntries       []HeaderEntry                 `json:"headerEntries,omitempty"`
	Body                string                        `json:"body,omitempty"`
	BodyBase64          string                        `json:"bodyBase64,omitempty"`
	BodySize            int                           `json:"bodySize"`
	BodyTruncated       bool                          `json:"bodyTruncated"`
	RequestBodyReadOnly bool                          `json:"requestBodyReadOnly,omitempty"`
	RequestStreaming    bool                          `json:"requestStreaming"`
	ContentEncoding     string                        `json:"contentEncoding,omitempty"`
	Timestamp           time.Time                     `json:"timestamp"`
	Host                string                        `json:"host"`
	Path                string                        `json:"path"`
	Query               string                        `json:"query"`
	Protocol            string                        `json:"protocol"`
	ProtocolVersion     string                        `json:"protocolVersion"`
	IsWebSocket         bool                          `json:"isWebSocket"`
	IsSSE               bool                          `json:"isSSE"`
	ClientAddress       string                        `json:"clientAddress,omitempty"`
	ClientPort          int                           `json:"clientPort,omitempty"`
	TrafficPolicy       *TrafficPolicyExecutionResult `json:"trafficPolicy,omitempty"`
	SourceProvenance    map[string]any                `json:"sourceProvenance,omitempty"`
}

type ResponseData struct {
	policyEventMetadata
	streamBody *CapturedStreamBody
	ResponseMutable      bool                          `json:"responseMutable"`
	ResponseBodyWritable bool                          `json:"responseBodyWritable"`
	RequestID            int64                         `json:"requestId"`
	RequestMethod        string                        `json:"requestMethod,omitempty"`
	RequestURL           string                        `json:"requestUrl,omitempty"`
	StatusCode           int                           `json:"statusCode"`
	Headers              map[string]string             `json:"headers,omitempty"`
	HeaderEntries        []HeaderEntry                 `json:"headerEntries,omitempty"`
	Body                 string                        `json:"body,omitempty"`
	BodyBase64           string                        `json:"bodyBase64,omitempty"`
	BodySize             int                           `json:"bodySize"`
	BodyTruncated        bool                          `json:"bodyTruncated"`
	ContentEncoding      string                        `json:"contentEncoding,omitempty"`
	Duration             int64                         `json:"duration"`
	ProtocolVersion      string                        `json:"protocolVersion"`
	IsWebSocket          bool                          `json:"isWebSocket"`
	IsSSE                bool                          `json:"isSSE"`
	TLSInfo              *TLSInfo                      `json:"tlsInfo,omitempty"`
	TrafficPolicy        *TrafficPolicyExecutionResult `json:"trafficPolicy,omitempty"`
	Timing               *RequestTiming                `json:"timing,omitempty"`
	Timestamp            time.Time                     `json:"timestamp"`
	SourceProvenance     map[string]any                `json:"sourceProvenance,omitempty"`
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

// SetRuntimeEventSink replaces the host event consumer. The sink must be bounded and nonblocking.
func SetRuntimeEventSink(sink RuntimeEventSink) {
	if sink == nil {
		SetRuntimeBodyEventSink(nil)
		return
	}
	setEventSink(func(id int64, kind, payload string, _ []byte) bool {
		return sink(id, kind, payload)
	}, false, nil)
}

func SetRuntimeBodyEventSink(sink RuntimeBodyEventSink) {
	setEventSink(sink, true, nil)
}

func SetRuntimeCaptureEventSink(sink RuntimeBodyEventSink, streams RuntimeStreamEventSink) {
	setEventSink(sink, true, streams)
}

func setEventSink(sink RuntimeBodyEventSink, binary bool, streams RuntimeStreamEventSink) {
	eventSinkUpdateMu.Lock()
	defer eventSinkUpdateMu.Unlock()

	eventSinkMu.Lock()
	previous := eventSink
	eventSink = nil
	eventSinkMu.Unlock()
	if previous != nil {
		releasePublishedBreakpointsForConsumer(previous, "consumer_closed")
		releaseAllPendingRequests(Action{Type: "continue"})
	} else if sink == nil {
		releasePublishedBreakpoints("consumer_closed")
		releaseAllPendingRequests(Action{Type: "continue"})
	}
	if previous != nil {
		previous.active.Wait()
	}
	if sink != nil {
		eventSinkMu.Lock()
		eventSink = &runtimeEventConsumer{sink: sink, binary: binary, streamSink: streams}
		eventSinkMu.Unlock()
	}
}

// ClearRuntimeEventSink stops callback delivery and releases paused requests.
func ClearRuntimeEventSink() {
	SetRuntimeEventSink(nil)
}

func captureRuntimeEventConsumer() *runtimeEventConsumer {
	eventSinkMu.RLock()
	defer eventSinkMu.RUnlock()
	return eventSink
}

func withRuntimeEventConsumer(ctx context.Context, consumer *runtimeEventConsumer) context.Context {
	return context.WithValue(ctx, runtimeEventConsumerKey{}, consumer)
}

func runtimeEventConsumerFromContext(ctx context.Context) *runtimeEventConsumer {
	if ctx != nil {
		if consumer, bound := ctx.Value(runtimeEventConsumerKey{}).(*runtimeEventConsumer); bound {
			return consumer
		}
	}
	return captureRuntimeEventConsumer()
}

func (consumer *runtimeEventConsumer) available() bool {
	eventSinkMu.RLock()
	defer eventSinkMu.RUnlock()
	return consumer != nil && consumer == eventSink
}

func (consumer *runtimeEventConsumer) registerPendingAction(id int64, ch chan Action) bool {
	eventSinkMu.RLock()
	defer eventSinkMu.RUnlock()
	if consumer == nil || consumer != eventSink {
		return false
	}
	pendingRequests.Store(id, ch)
	return true
}

func (consumer *runtimeEventConsumer) dispatch(id int64, kind, payload string) bool {
	return consumer.dispatchBody(id, kind, payload, nil)
}

func (consumer *runtimeEventConsumer) dispatchBody(id int64, kind, payload string, body []byte) bool {
	eventSinkMu.RLock()
	if consumer == nil || consumer != eventSink {
		eventSinkMu.RUnlock()
		return false
	}
	consumer.active.Add(1)
	eventSinkMu.RUnlock()
	defer consumer.active.Done()
	return consumer.sink(id, kind, payload, body)
}

func (consumer *runtimeEventConsumer) dispatchStream(id int64, kind string, payload []byte, body *CapturedStreamBody) bool {
	eventSinkMu.RLock()
	if consumer == nil || consumer != eventSink || consumer.streamSink == nil {
		eventSinkMu.RUnlock()
		return false
	}
	consumer.active.Add(1)
	eventSinkMu.RUnlock()
	defer consumer.active.Done()
	return consumer.streamSink(id, kind, payload, body)
}

func SetRequestInterceptionEnabled(enabled bool) {
	requestInterceptionMu.Lock()
	requestInterceptionEnabled = enabled
	requestInterceptionMu.Unlock()
	debugProxy("[PROXY] Request interception enabled: %t", enabled)
	if !enabled {
		releasePublishedBreakpoints("stopped")
		released := releaseAllPendingRequests(Action{Type: "continue"})
		if released > 0 {
			debugProxy("[PROXY] Released %d pending request(s) after disabling interception", released)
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

const (
	ExternalBodyThreshold = 32 << 10
	InlineBodyPreview     = 4 << 10
)

func (consumer *runtimeEventConsumer) preview(body []byte, contentLength int64) (string, int, bool) {
	if consumer != nil && consumer.binary && len(body) >= ExternalBodyThreshold {
		size, incomplete := resolveBodySize(body, contentLength)
		return base64.StdEncoding.EncodeToString(body[:InlineBodyPreview]), size, incomplete || len(body) > capturePreviewLimit()
	}
	return captureBodyPreview(body, contentLength)
}

func captureBodyPreview(rawBody []byte, contentLength int64) (string, int, bool) {
	bodySize, bodyTruncated := resolveBodySize(rawBody, contentLength)
	preview := rawBody
	if len(preview) > capturePreviewLimit() {
		preview = preview[:capturePreviewLimit()]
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
			debugProxy("[PROXY] bodyBase64 decode failed: %v", err)
			return []byte(action.Body)
		}
		return decoded
	}
	return []byte(action.Body)
}

func hasActionBody(action Action) bool {
	return action.ReplaceBody || action.Body != "" || action.BodyBase64 != ""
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
			debugProxy("[PROXY] skipping body replace with invalid regex %q: %v", op.Find, err)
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

func applyActionHeaderValues(header http.Header, headers map[string][]string) {
	if header == nil {
		return
	}
	for name, values := range headers {
		header[http.CanonicalHeaderKey(name)] = values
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
		debugProxy("[PROXY] failed to read request body for rewrite: %v", err)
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
			debugProxy("[PROXY] invalid action URL")
		}
	}
	removeActionHeaders(req.header(), action.RemoveHeaders)
	if action.Headers != nil {
		applyActionHeaders(req.header(), action.Headers)
	}
	applyActionHeaderValues(req.header(), action.HeaderValues)
	if hasActionBody(action) {
		applyActionBodyToRequest(req, resolveActionBody(action))
	}
	if requestOps := selectBodyOps(action.BodyOps, "request"); len(requestOps) > 0 {
		applyActionBodyToRequest(req, applyBodyOps(req.body(), requestOps))
	}
	req.syncHost()
}

func normalizeMockStatusCode(statusCode int) int {
	if statusCode == 0 {
		return http.StatusOK
	}
	if statusCode < 100 || statusCode > 599 {
		debugProxy("[PROXY] invalid mock status code %d, using 200", statusCode)
		return http.StatusOK
	}
	return statusCode
}

func buildMockResponse(action Action) *proxy.Response {
	return buildMockResponseWithContext(context.Background(), action)
}

func buildMockResponseWithContext(ctx context.Context, action Action) *proxy.Response {
	if err := sleepIfPositive(ctx, time.Duration(action.DelayMs)*time.Millisecond); err != nil {
		return &proxy.Response{StatusCode: http.StatusRequestTimeout, Header: make(http.Header)}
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
	standalone   bool
	eventContext context.Context
	proxy.BaseAddon

	// Per-flow request metadata stored for the response stage.
	flowMeta      sync.Map // key: uuid.UUID (flow.Id), value: *flowMetadata
	clientSources sync.Map // key: *proxy.ClientConn, value: mobile tunnel device id
}

type flowMetadata struct {
	streamBody               *CapturedStreamBody
	requestData              RequestData
	gatewayRule              gatewayDomainRule
	requestDispatched        bool
	upstreamProtocol         string
	upstreamTLS              *TLSInfo
	upstreamPolicy           *TrafficPolicyExecutionResult
	upstreamTiming           *RequestTiming
	consumer                 *runtimeEventConsumer
	reqID                    int64
	startTime                time.Time
	program                  *publishedPolicy
	policyRequest            policyRequestSnapshot
	isSSE                    bool
	isWS                     bool
	proto                    string // HTTP protocol version observed for the request.
	responseBodyOps          []BodyOp
	streamHeadersEmitted     bool
	streamMessagesEmitted    bool
	streamResponseSize       int64
	streamResponseIncomplete bool
	sourceProvenance         map[string]any
	upstreamFailure          *upstreamFailureEvidence
}

// beginRequest snapshots the active policy before reading any body bytes.
func (a *ForceSniffAddon) beginRequest(f *proxy.Flow) {
	stripForceSniffRequestHeaders(f.Request.Header)
	startTime := time.Now()
	reqID := nextNativeEventID()

	req := f.Request
	reqURL := req.URL.String()
	program := activePolicy.Load()
	consumer := runtimeEventConsumerFromContext(a.eventContext)
	ctx := withRuntimeEventConsumer(proxyRequestContext(req), consumer)
	policyContext := contextWithPolicy(ctx, program)
	gatewayRule := gatewayRuleWithPolicy(policyContext, req.URL.Host)
	gatewayAction := gatewayRule.Action
	if gatewayAction == "silent" {
		return
	}
	if gatewayAction == "block" {
		f.Response = &proxy.Response{StatusCode: http.StatusForbidden, Body: []byte("Request blocked by ForceSniff Gateway")}
		return
	}

	if !a.standalone && f.ConnContext != nil && f.ConnContext.ClientConn != nil && f.ConnContext.ClientConn.Conn != nil {
		remoteAddr := f.ConnContext.ClientConn.Conn.RemoteAddr().String()
		if !clientAllowed(remoteAddr) {
			debugProxy("[PROXY] rejected client %s because LAN access is not authorized", remoteAddr)
			f.Response = &proxy.Response{
				StatusCode: http.StatusForbidden,
				Header:     http.Header{"Content-Type": []string{"text/plain"}},
				Body:       []byte("ForceSniff proxy is loopback-only unless LAN access is explicitly enabled for this client."),
			}
			return
		}
	}

	debugProxy("[PROXY] request %s %s", req.Method, req.Proto)

	// Detect request protocol features.
	isWS := isWebSocketUpgrade(req.Header)
	isSSE := isSSERequest(req.Header)
	protoVersion := req.Proto // Actual negotiated version such as HTTP/1.1 or HTTP/2.0.

	if isWS {
		debugProxy("[PROXY] WebSocket upgrade request")
	}
	if isSSE {
		debugProxy("[PROXY] SSE request")
	}

	sourceProvenance := flowRequestSourceProvenance(req, flowClientConn(f))
	if a.standalone {
		if sourceProvenance == nil {
			sourceProvenance = make(map[string]any)
		}
		sourceProvenance["captureSource"] = "mobileStandalone"
	}
	if device, ok := a.clientSources.Load(flowClientConn(f)); ok {
		if sourceProvenance == nil {
			sourceProvenance = make(map[string]any)
		}
		sourceProvenance["captureSource"] = "mobileIpTunnel"
		sourceProvenance["deviceId"] = device
	}
	if gatewayAction == "pause" {
		if sourceProvenance == nil {
			sourceProvenance = make(map[string]any)
		}
		sourceProvenance["gatewayPause"] = true
	}

	// Persist request metadata for the response callback.
	meta := &flowMetadata{
		consumer:         consumer,
		reqID:            reqID,
		startTime:        startTime,
		program:          program,
		isSSE:            isSSE,
		isWS:             isWS,
		proto:            protoVersion,
		sourceProvenance: sourceProvenance,
	}
	meta.gatewayRule = gatewayRule
	a.flowMeta.Store(f.Id, meta)
	f.OnDone(func() {
		a.flowMeta.Delete(f.Id)
		policyByRequest.Delete(reqID)
	})

	// Capture request headers preserving duplicates.
	headerEntries := headersToEntries(req.Header)

	contentEncoding := req.Header.Get("Content-Encoding")
	clientAddress := ""
	clientPort := 0
	if f.ConnContext != nil && f.ConnContext.ClientConn != nil {
		clientAddress, clientPort = resolveClientAddress(f.ConnContext.ClientConn.Conn)
	}

	meta.requestData = RequestData{
		ID:                  reqID,
		Method:              req.Method,
		URL:                 reqURL,
		HeaderEntries:       headerEntries,
		ContentEncoding:     contentEncoding,
		Timestamp:           startTime,
		Host:                req.URL.Host,
		Path:                req.URL.Path,
		Query:               req.URL.RawQuery,
		Protocol:            req.URL.Scheme,
		ProtocolVersion:     protoVersion,
		IsWebSocket:         isWS,
		IsSSE:               isSSE,
		ClientAddress:       clientAddress,
		ClientPort:          clientPort,
		SourceProvenance:    sourceProvenance,
	}
}

func (a *ForceSniffAddon) Request(f *proxy.Flow) {
	raw, ok := a.flowMeta.Load(f.Id)
	if !ok && f.Done() == nil {
		// Standalone flows may be provided without the fork's header callback.
		a.beginRequest(f)
		raw, ok = a.flowMeta.Load(f.Id)
	}
	if !ok {
		return
	}
	meta := raw.(*flowMetadata)
	if meta.requestDispatched {
		return
	}
	meta.requestDispatched = true
	consumer, reqID, program := meta.consumer, meta.reqID, meta.program
	req, gatewayRule := f.Request, meta.gatewayRule
	gatewayAction := gatewayRule.Action
	ctx := withRuntimeEventConsumer(proxyRequestContext(req), consumer)
	policyContext := contextWithPolicy(ctx, program)
	requestData := meta.requestData
	requestData.RequestBodyReadOnly = f.Stream
	if raw := req.Raw(); f.Stream && raw != nil && raw.Body != nil && raw.Body != http.NoBody {
		requestData.RequestStreaming = true
	}
	requestData.BodyBase64, requestData.BodySize, requestData.BodyTruncated = consumer.preview(req.Body, resolveRequestContentLength(req))
	meta.requestData = requestData
	req.Header.Set(forcesniffRequestIDHeader, strconv.FormatInt(reqID, 10))
	emitGRPCRequestStreamEvents(consumer, reqID, req.Header, req.URL.Path, req.Body)

	var action Action
	if program != nil {
		if program.requestRules || program.responseRules {
			meta.policyRequest = requestPolicyView(requestData, req.Body)
		}
		policyByRequest.Store(reqID, program)
		action = evaluatePublishedRequest(policyContext, program, requestData, meta.policyRequest, gatewayRule, req.Body)
	} else if consumer.available() {
		if !isRequestInterceptionEnabled() && gatewayAction != "pause" {
			emitNativePolicyEventForConsumer(consumer, reqID, "request_observe", requestData, req.Body)
			return
		}
		ch := make(chan Action, 1)
		if !consumer.registerPendingAction(reqID, ch) {
			return
		}
		if !emitNativePolicyEventForConsumer(consumer, reqID, "request", requestData, req.Body) {
			pendingRequests.Delete(reqID)
			return
		}
		action = waitForPendingActionWithContext(ctx, reqID, ch, "request", pendingActionTimeout)
	}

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
		f.Response = buildMockResponseWithContext(policyContext, action)
		return
	case "modify":
		if requestData.RequestBodyReadOnly && (hasActionBody(action) || len(selectBodyOps(action.BodyOps, "request")) > 0) {
			f.Response = &proxy.Response{StatusCode: http.StatusNotImplemented, Header: http.Header{"Content-Type": {"text/plain"}}, Body: []byte("Body editing is unavailable for a streaming request; header controls remain available.")}
			return
		}
		applyModifyActionToRequest(mitmRequestAdapter{req: f.Request}, action)
		meta.responseBodyOps = selectBodyOps(action.BodyOps, "response")
	}
}

// Response publishes the final observation after EOF or a terminal read error.
func (a *ForceSniffAddon) Response(f *proxy.Flow) {
	// Load the request metadata captured earlier for this flow.
	metaVal, ok := a.flowMeta.LoadAndDelete(f.Id)
	if !ok {
		return
	}
	meta := metaVal.(*flowMetadata)
	defer policyByRequest.Delete(meta.reqID)

	resp := f.Response
	if resp == nil {
		return
	}
	if !f.Stream && responseBodyOpsAllowed(meta, resp) {
		if resp.Header == nil {
			resp.Header = make(http.Header)
		}
		resp.Body = applyResponseBodyOps(resp.Body, resp.Header, meta.responseBodyOps)
	}

	if failure := takeUpstreamFailure(resp, meta.reqID); failure != nil {
		meta.upstreamFailure = failure
	}
	upstreamProtoVersion, upstreamTLSInfo, trafficPolicy, timing := popResponseMetadata(resp)
	if meta.streamHeadersEmitted {
		upstreamProtoVersion, upstreamTLSInfo = meta.upstreamProtocol, meta.upstreamTLS
		trafficPolicy, timing = meta.upstreamPolicy, meta.upstreamTiming
	}

	debugProxy("[PROXY] response %d", resp.StatusCode)

	// Retain actual end-of-stream metadata without promoting wire trailers to headers.
	capturedHeader := captureResponseHeaders(resp)

	// Capture response headers preserving duplicates.
	responseHeaderEntries := headersToEntries(capturedHeader)

	contentLength := resolveResponseContentLength(resp)
	if meta.streamResponseSize > contentLength {
		contentLength = meta.streamResponseSize
	}
	responseBodyBase64, responseBodySize, responseBodyTruncated := meta.consumer.preview(resp.Body, contentLength)
	responseBodyTruncated = responseBodyTruncated || meta.streamResponseIncomplete
	responseContentEncoding := resp.Header.Get("Content-Encoding")

	// Detect SSE responses.
	isSSEResp := isSSEResponse(resp.Header)
	if isSSEResp {
		debugProxy("[PROXY] SSE response")
	}

	// Detect WebSocket upgrade responses.
	isWSResp := resp.StatusCode == http.StatusSwitchingProtocols
	if isWSResp {
		debugProxy("[PROXY] WebSocket upgrade response")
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
				debugProxy("[PROXY] TLS details: %s, %s", tlsInfo.Protocol, tlsInfo.CipherSuite)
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
		streamBody:       meta.streamBody,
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
		SourceProvenance: attachUpstreamFailure(responseProvenance, meta.upstreamFailure),
	}
	if !meta.streamMessagesEmitted {
		emitGRPCResponseStreamEvents(meta.consumer, meta.reqID, resp.StatusCode, capturedHeader, resp.Body)
	} else if isStreamingGRPCHeader(resp.Header) && len(resp.Trailer) > 0 {
		emitGRPCMetadata(meta.consumer, meta.reqID, "trailer", capturedHeader, resp.StatusCode, "", "", true)
	}

	if meta.program != nil {
		a.completePublishedResponse(f, meta, responseData)
		return
	}

	if meta.consumer.available() {
		if !isRequestInterceptionEnabled() || meta.streamMessagesEmitted {
			messageType := "response"
			if meta.streamMessagesEmitted {
				messageType = "response_observe"
			}
			emitNativePolicyEventForConsumer(meta.consumer, meta.reqID, messageType, responseData, resp.Body)
			return
		}

		// Response runs before the buffered body is written to the client, so
		// waiting here is what makes a conditional response breakpoint pause.
		if f.Stream || isWSResp || resp.StatusCode < 200 {
			emitNativePolicyEventForConsumer(meta.consumer, meta.reqID, "response_observe", responseData, resp.Body)
			return
		}
		bodyWritable := !responseBodyTruncated && f.Request.Method != http.MethodHead && resp.StatusCode != http.StatusPartialContent
		responseData.ResponseMutable = true
		responseData.ResponseBodyWritable = bodyWritable
		ch := make(chan Action, 1)
		if !meta.consumer.registerPendingAction(meta.reqID, ch) {
			return
		}
		if !emitNativePolicyEventForConsumer(meta.consumer, meta.reqID, "response", responseData, resp.Body) {
			pendingRequests.Delete(meta.reqID)
			return
		}
		ctx := withRuntimeEventConsumer(proxyRequestContext(f.Request), meta.consumer)
		action := waitForPendingActionWithPreparation(ctx, meta.reqID, ch, "response", pendingActionTimeout, func(prepared Action) {
			applyResponseAction(f, prepared, bodyWritable)
		})
		applyResponseAction(f, action, bodyWritable)
		resp = f.Response
		filterHTTP3Advertisement(f.Request.URL.Host, resp.Header)
		responseData.ResponseMutable = false
		responseData.ResponseBodyWritable = false
		responseData.StatusCode = resp.StatusCode
		responseData.HeaderEntries = headersToEntries(captureResponseHeaders(resp))
		responseData.BodyBase64, responseData.BodySize, responseData.BodyTruncated = captureBodyPreview(resp.Body, resolveResponseContentLength(resp))
		responseData.ContentEncoding = resp.Header.Get("Content-Encoding")
		if meta.sourceProvenance != nil {
			responseData.SourceProvenance = responseSourceProvenance(meta.sourceProvenance, resp.StatusCode)
		}
		responseData.SourceProvenance = attachUpstreamFailure(responseData.SourceProvenance, meta.upstreamFailure)
		if ctx.Err() != nil {
			if responseData.SourceProvenance == nil {
				responseData.SourceProvenance = map[string]any{}
			}
			responseData.SourceProvenance["responseOutcome"] = "cancelled"
		} else if action.Type == "drop" {
			if responseData.SourceProvenance == nil {
				responseData.SourceProvenance = map[string]any{}
			}
			responseData.SourceProvenance["responseOutcome"] = "aborted"
		}
		emitNativePolicyEventForConsumer(meta.consumer, meta.reqID, "response_final", responseData, resp.Body)
		return
	}
}

func captureResponseHeaders(resp *proxy.Response) http.Header {
	headers := make(http.Header, len(resp.Header)+len(resp.Trailer))
	for name, values := range resp.Header {
		headers[name] = values
	}
	for name, values := range resp.Trailer {
		headers[name] = values
	}
	return headers
}

func responseHeaderWritable(name string) bool {
	switch strings.ToLower(name) {
	case "connection", "content-encoding", "content-length", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade":
		return false
	}
	return true
}

func applyResponseAction(f *proxy.Flow, action Action, bodyWritable bool) {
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
		if action.StatusCode >= 200 && action.StatusCode <= 599 {
			f.Response.StatusCode = action.StatusCode
		}
		if f.Response.Header == nil {
			f.Response.Header = make(http.Header)
		}
		for _, name := range action.RemoveHeaders {
			if responseHeaderWritable(name) {
				removeActionHeaders(f.Response.Header, []string{name})
			}
		}
		for name, value := range action.Headers {
			if responseHeaderWritable(name) {
				applyActionHeaders(f.Response.Header, map[string]string{name: value})
			}
		}
		for name, values := range action.HeaderValues {
			if responseHeaderWritable(name) {
				f.Response.Header[http.CanonicalHeaderKey(name)] = values
			}
		}
		if action.StripBody || bodyWritable && hasActionBody(action) {
			body := resolveActionBody(action)
			if action.StripBody {
				body = []byte{}
			}
			if len(body) <= 5*1024*1024 {
				f.Response.Body = body
				f.Response.Trailer = nil
				for _, name := range []string{"Content-Encoding", "Content-MD5", "Digest", "Content-Digest", "Repr-Digest", "ETag", "Content-Range", "Accept-Ranges", "Trailer", "Transfer-Encoding"} {
					f.Response.Header.Del(name)
				}
				f.Response.Header.Set("Content-Length", strconv.Itoa(len(body)))
			}
		}
		switch f.Response.StatusCode {
		case http.StatusNoContent, http.StatusResetContent, http.StatusNotModified:
			f.Response.Body = []byte{}
			f.Response.Trailer = nil
			f.Response.Header.Del("Content-Length")
			f.Response.Header.Del("Trailer")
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
	normalizedDomains := normalizeSSLBypassDomains(domains)
	sslBypassMutex.Lock()
	sslBypassList = normalizedDomains
	sslBypassMutex.Unlock()
	debugProxy("[PROXY] SSL bypass list updated: %v", normalizedDomains)
	return nil
}

func normalizeSSLBypassDomains(domains []string) []string {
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
	return normalizedDomains
}

// shouldBypassSSL reports whether the host should bypass HTTPS interception.
func shouldBypassSSL(host string) bool {
	if network := activeNetworkPolicy(nil); network != nil {
		return sslBypassMatches(host, network.sslBypass)
	}
	sslBypassMutex.RLock()
	defer sslBypassMutex.RUnlock()
	return sslBypassMatches(host, sslBypassList)
}

func sslBypassMatches(host string, domains []string) bool {
	h := normalizeBypassHost(host)
	if h == "" {
		return false
	}

	for _, domain := range domains {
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
		debugProxy("[PROXY] upstream proxy configured")
	} else {
		debugProxy("[PROXY] upstream proxy cleared")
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
	debugProxy("[PROXY] upstream proxy bypass list updated: %v", normalized)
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
	return hostBypassesUpstreamWithPatterns(host, currentUpstreamBypassPatterns())
}

func hostBypassesUpstreamWithPatterns(host string, patterns []string) bool {
	normalized := normalizeUpstreamHost(host)
	if normalized == "" {
		return false
	}
	if isBuiltinUpstreamBypass(normalized) {
		return true
	}
	for _, pattern := range patterns {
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

// ResumeRequest resumes a previously suspended request.
func ResumeRequest(id int64, actionJSON string) {
	var action Action
	if err := json.Unmarshal([]byte(actionJSON), &action); err != nil {
		debugProxy("[PROXY] failed to parse Action JSON: %v", err)
		action = Action{Type: "continue"}
	}

	if !completePendingRequest(id, action) {
		debugProxy("[PROXY] pending request ID not found: %d", id)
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
		case queued := <-requestCh:
			if queued.Type == "hold" {
				action.PreparedResponse = queued.PreparedResponse
			}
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
	return waitForPendingActionWithPreparation(ctx, id, ch, description, timeout, nil)
}

func waitForPendingActionWithPreparation(ctx context.Context, id int64, ch <-chan Action, description string, timeout time.Duration, prepare func(Action)) (result Action) {
	consumer := runtimeEventConsumerFromContext(ctx)
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	defer pendingRequests.Delete(id)
	reason := "action"
	defer func() {
		payload, _ := json.Marshal(map[string]string{"phase": description, "action": result.Type, "reason": reason})
		consumer.dispatch(id, "pending_complete", string(payload))
	}()
	fallback := Action{Type: "continue"}
	for {
		select {
		case action := <-ch:
			if ctx.Err() != nil {
				reason = "cancelled"
				return Action{Type: "drop"}
			}
			if prepare != nil && action.PreparedResponse != nil && action.PreparedResponse.Type == "modify" {
				prepare(*action.PreparedResponse)
				prepare = nil
			}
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
			debugProxy("[PROXY] timed out waiting for %s action: %s", description, fallback.Type)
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
		listenPolicyTimer = time.AfterFunc(time.Until(expiresAt), guardedWorker("listen-policy-expiry", closeUnauthorizedProxyClients, nil))
	}
	listenPolicyMu.Unlock()
	closeUnauthorizedProxyClients()
	return nil
}

func closeUnauthorizedProxyClients() {
	closeUnauthorizedQUICClients()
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
	if client == nil || client.Conn == nil {
		return
	}
	installInboundClientHelloTap(client.Conn)
	if a.standalone {
		return
	}
	primeProcessCache(client.Conn.RemoteAddr())
	proxyClientMu.Lock()
	proxyClientConnections[client.Conn] = struct{}{}
	proxyClientMu.Unlock()
	if !clientAllowed(client.Conn.RemoteAddr().String()) {
		_ = client.Conn.Close()
	}
}

func (a *ForceSniffAddon) ClientDisconnected(client *proxy.ClientConn) {
	if client == nil || client.Conn == nil {
		return
	}
	a.clientSources.Delete(client)
	forgetInboundClientHello(client.Conn)
	if a.standalone {
		return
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

	if mitmProxy != nil || inProcessCapture.Load() {
		return fmt.Errorf("proxy server is already running")
	}

	if err := ensurePortAvailable(port); err != nil {
		return err
	}

	consumer := captureRuntimeEventConsumer()
	// HTTP uses the shared transport directly. Only opaque CONNECT and
	// plaintext tunnel classification need a byte stream. Keep it private.
	gateway := newBoundedIngress("forcesniff-tunnels", 1024, 4096)
	gatewayAddress, err := runtimeProxyGateway.startWithListener(gateway, nil, false)
	if err != nil {
		return err
	}

	opts := &proxy.Options{
		Addr:                listenAddress(port),
		ReadHeaderTimeout:   10 * time.Second,
		IdleTimeout:         30 * time.Second,
		MaxHeaderBytes:      32 << 10,
		StreamLargeBodies:   streamLargeBodiesThresholdBytes,
		Upstream:            gatewayAddress,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" || address != mobileGatewayAuthority {
				return nil, fmt.Errorf("invalid internal tunnel destination")
			}
			return gateway.dial(ctx)
		},
		AcceptOriginRequest: acceptLocalReverseProxyRequest,
		RejectRequest: func(req *http.Request) bool {
			return gatewayRuleWithPolicy(req.Context(), upstreamRequestHost(req)).Action == "block"
		},
		OnClientTLSFailure: func(authority string, conn net.Conn, err error) {
			captureClientTLSFailureForConsumer(consumer, authority, conn, err)
		},
		NewCaFunc: func() (cert.CA, error) { return captureCA{}, nil },
		ServeSocks5: func(client net.Conn) {
			serveLocalSocks5(client, port)
		},
	}

	// The explicit upstream proxy, if configured, is applied by the runtime gateway.
	upstreamProxyMutex.RLock()
	if upstreamProxyURL != "" {
		debugProxy("[PROXY] runtime gateway will chain an explicit upstream proxy")
	}
	upstreamProxyMutex.RUnlock()

	runtimeProxyGateway.bindIngress(opts, consumer)
	p, err := proxy.NewProxy(opts)
	if err != nil {
		runtimeProxyGateway.stop()
		return fmt.Errorf("failed to create proxy instance: %w", err)
	}
	opts.ServeLocalTLS = func(client net.Conn) {
		serveLocalReverseTLS(client, port, p.GetCertificateByCN)
	}

	// Configure SSL bypass rules.
	// Authenticate at the entry point, before CONNECT can bypass Request hooks.
	p.SetAuthProxy(authorizeProxyClient)
	p.SetShouldInterceptRule(func(req *http.Request) bool {
		if !CaptureCertificateAvailable() || gatewayBypassesSSL(req.Host) {
			return false
		}
		return processAllowsMitm(req)
	})

	// Register the ForceSniff addon.
	p.AddAddon(&ForceSniffAddon{
		eventContext: withRuntimeEventConsumer(context.Background(), consumer),
	})

	mitmProxy = p

	startupErr := make(chan error, 1)
	safeGo("proxy-server", func() {
		if err := p.Start(); err != nil {
			log.Printf("[PROXY] proxy server error: %v", err)
			startupErr <- err
			return
		}
		startupErr <- nil
	}, func() {
		_ = p.Close()
		startupErr <- fmt.Errorf("proxy server stopped unexpectedly")
	})

	if err := waitForProxyReady(port, startupErr); err != nil {
		p.Close()
		mitmProxy = nil
		runtimeProxyGateway.stop()
		return err
	}

	log.Printf("[PROXY] go-mitmproxy proxy server started on port %d (inbound TLS ALPN: h2, http/1.1)", port)
	noteProxyListening(port, consumer)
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
		debugProxy("[PROXY] Released %d pending request(s) during shutdown", released)
	}

	if mitmProxy != nil {
		mitmProxy.Close()
		// Hijacked CONNECT and HTTP/2 sessions outlive http.Server.Close.
		proxyClientMu.Lock()
		clients := make([]net.Conn, 0, len(proxyClientConnections))
		for conn := range proxyClientConnections {
			clients = append(clients, conn)
		}
		proxyClientMu.Unlock()
		for _, conn := range clients {
			_ = conn.Close()
		}
		mitmProxy = nil
		log.Printf("[PROXY] proxy server stopped")
	}
	portForwardManager.stopAll()
	runtimeProxyGateway.stop()
	noteProxyStopped()
}
