package mitm

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	xproxy "golang.org/x/net/proxy"
)

type callbackEvent struct {
	ID       int64
	Type     string
	Request  *RequestData
	Response *ResponseData
}

type callbackRecorder struct {
	mu     sync.Mutex
	events []callbackEvent
}

func (r *callbackRecorder) add(event callbackEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, event)
}

func (r *callbackRecorder) waitFor(t *testing.T, description string, predicate func(callbackEvent) bool) callbackEvent {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		r.mu.Lock()
		for _, event := range r.events {
			if predicate(event) {
				r.mu.Unlock()
				return event
			}
		}
		r.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}

	t.Fatalf("timed out waiting for %s", description)
	return callbackEvent{}
}

func TestForceSniffNativeProxySmoke(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)

	port := reservePort(t)
	proxyURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("failed to parse proxy URL: %v", err)
	}

	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)

		body, readErr := io.ReadAll(r.Body)
		if readErr != nil {
			t.Errorf("failed to read upstream request body: %v", readErr)
			http.Error(w, "failed to read body", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("X-Upstream-Path", r.URL.Path)

		switch r.URL.Path {
		case "/passthrough":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte("passthrough:" + string(body)))
		case "/rewritten":
			if got := r.Header.Get("X-Rewrite-Test"); got != "1" {
				t.Errorf("expected rewritten header to reach upstream, got %q", got)
			}
			if got := r.Header.Get("X-Remove-Me"); got != "" {
				t.Errorf("expected removed header to be absent upstream, got %q", got)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("rewritten:" + r.URL.RawQuery))
		case "/body-rewrite":
			if got := r.Header.Get("Content-Length"); got != fmt.Sprint(len("rewritten body")) {
				t.Errorf("expected rewritten content length %d, got %q", len("rewritten body"), got)
			}
			if got := r.Header.Get(forcesniffRequestActionHeader); got != "" {
				t.Errorf("expected internal action header to be stripped, got %q", got)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("body:" + string(body)))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("upstream"))
		}
	}))
	defer upstream.Close()

	recorder := &callbackRecorder{}
	SetDartCallback(func(id int64, messageType string, payload string) {
		switch messageType {
		case "request":
			var request RequestData
			if err := json.Unmarshal([]byte(payload), &request); err != nil {
				t.Errorf("failed to decode request callback: %v", err)
				ResumeRequest(id, marshalAction(t, Action{Type: "continue"}))
				return
			}

			recorder.add(callbackEvent{ID: id, Type: messageType, Request: &request})
			ResumeRequest(id, marshalAction(t, actionForPath(request.URL, upstream.URL)))
		case "response":
			var response ResponseData
			if err := json.Unmarshal([]byte(payload), &response); err != nil {
				t.Errorf("failed to decode response callback: %v", err)
				ResumeRequest(id, marshalAction(t, Action{Type: "continue"}))
				return
			}

			recorder.add(callbackEvent{ID: id, Type: messageType, Response: &response})
			ResumeRequest(id, marshalAction(t, Action{Type: "continue"}))
		case "pending_complete":
			// Completion notifications do not require another action.
		case "response_final":
			// The final capture follows the response decision.
		default:
			t.Errorf("unexpected callback type %q", messageType)
		}
	})

	if err := StartProxyServer(port); err != nil {
		t.Fatalf("failed to start proxy: %v", err)
	}

	client := &http.Client{
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			DisableKeepAlives: true,
		},
		Timeout: 5 * time.Second,
	}

	passthroughResponse, err := client.Post(
		upstream.URL+"/passthrough?mode=proxy",
		"text/plain",
		strings.NewReader("hello"),
	)
	if err != nil {
		t.Fatalf("failed to send passthrough request: %v", err)
	}
	assertHTTPResponse(t, passthroughResponse, http.StatusCreated, "passthrough:hello")

	passthroughRequestEvent := recorder.waitFor(t, "passthrough request callback", func(event callbackEvent) bool {
		return event.Type == "request" &&
			event.Request != nil &&
			hasPath(event.Request.URL, "/passthrough")
	})
	if got := decodedBodyPreview(
		t,
		passthroughRequestEvent.Request.Body,
		passthroughRequestEvent.Request.BodyBase64,
	); got != "hello" {
		t.Fatalf("expected passthrough request body to be captured, got %q", got)
	}
	if passthroughRequestEvent.Request.BodySize != len("hello") {
		t.Fatalf("expected passthrough request body size %d, got %d", len("hello"), passthroughRequestEvent.Request.BodySize)
	}
	if passthroughRequestEvent.Request.BodyTruncated {
		t.Fatal("expected passthrough request body preview to be complete")
	}

	passthroughResponseEvent := recorder.waitFor(t, "passthrough response callback", func(event callbackEvent) bool {
		return event.Type == "response" &&
			event.Response != nil &&
			event.ID == passthroughRequestEvent.ID
	})
	if passthroughResponseEvent.Response.StatusCode != http.StatusCreated {
		t.Fatalf("expected passthrough response status %d, got %d", http.StatusCreated, passthroughResponseEvent.Response.StatusCode)
	}

	rewriteRequest, err := http.NewRequest(http.MethodGet, upstream.URL+"/rewrite", nil)
	if err != nil {
		t.Fatalf("failed to build rewrite request: %v", err)
	}
	rewriteRequest.Header.Set("X-Remove-Me", "1")
	rewriteResponse, err := client.Do(rewriteRequest)
	if err != nil {
		t.Fatalf("failed to send rewrite request: %v", err)
	}
	assertHTTPResponse(t, rewriteResponse, http.StatusOK, "rewritten:source=proxy")
	if got := rewriteResponse.Header.Get("X-Upstream-Path"); got != "/rewritten" {
		t.Fatalf("expected rewritten upstream path header, got %q", got)
	}

	bodyRewriteResponse, err := client.Post(
		upstream.URL+"/rewrite-body",
		"text/plain",
		strings.NewReader("original body"),
	)
	if err != nil {
		t.Fatalf("failed to send body rewrite request: %v", err)
	}
	assertHTTPResponse(t, bodyRewriteResponse, http.StatusOK, "body:rewritten body")

	mockResponse, err := client.Get(upstream.URL + "/mock")
	if err != nil {
		t.Fatalf("failed to send mock request: %v", err)
	}
	assertHTTPResponse(t, mockResponse, http.StatusAccepted, "mocked by test")
	if got := mockResponse.Header.Get("X-Mocked-By"); got != "forcesniff" {
		t.Fatalf("expected mock response header to be returned, got %q", got)
	}

	dropResponse, err := client.Get(upstream.URL + "/drop")
	if err != nil {
		t.Fatalf("failed to send drop request: %v", err)
	}
	assertHTTPResponse(t, dropResponse, http.StatusForbidden, "Request dropped by ForceSniff")

	if hits := upstreamHits.Load(); hits != 3 {
		t.Fatalf("expected passthrough, rewrite, and body rewrite to reach upstream, got %d upstream hits", hits)
	}

	StopProxyServer()
	if !waitForPortClosed(port) {
		t.Fatalf("expected proxy port %d to be closed after stop", port)
	}

	_, err = client.Get(upstream.URL + "/after-stop")
	if err == nil {
		t.Fatal("expected proxied request to fail after proxy stop")
	}
}

func TestClearDartCallbackReleasesPendingStreamAction(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)

	messageID := nextNativeStreamMessageID()
	callbackSeen := make(chan struct{})
	var closeCallbackSeen sync.Once
	SetDartCallback(func(id int64, messageType string, payload string) {
		if id == messageID && messageType == "sse_event" {
			closeCallbackSeen.Do(func() {
				close(callbackSeen)
			})
		}
	})

	result := make(chan Action, 1)
	go func() {
		result <- emitSSEEvent(
			messageID,
			1001,
			sseEvent{event: "message", data: "pending"},
			false,
			true,
		)
	}()

	select {
	case <-callbackSeen:
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for SSE callback dispatch")
	}

	ClearDartCallback()

	select {
	case action := <-result:
		if action.Type != "continue" {
			t.Fatalf("expected pending stream action to continue, got %q", action.Type)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for pending stream action release")
	}

	if _, ok := pendingRequests.Load(messageID); ok {
		t.Fatalf("expected pending stream action %d to be removed", messageID)
	}
}

func TestDisablingRequestInterceptionReleasesPendingAction(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)

	messageID := nextNativeStreamMessageID()
	ch := make(chan Action, 1)
	pendingRequests.Store(messageID, ch)

	SetRequestInterceptionEnabled(false)

	select {
	case action := <-ch:
		if action.Type != "continue" {
			t.Fatalf("expected pending action to continue, got %q", action.Type)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for pending action release")
	}

	if _, ok := pendingRequests.Load(messageID); ok {
		t.Fatalf("expected pending action %d to be removed", messageID)
	}
}

func TestSetSSLBypassNormalizesDomains(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)

	if err := SetSSLBypass(`[" Example.COM:443 ","*.api.example.com","example.com.","[::1]:443","","example.com"]`); err != nil {
		t.Fatalf("failed to set SSL bypass list: %v", err)
	}

	if !shouldBypassSSL("service.example.com:443") {
		t.Fatal("expected suffix host to bypass SSL interception")
	}
	if !shouldBypassSSL("api.example.com") {
		t.Fatal("expected wildcard-normalized host to bypass SSL interception")
	}
	if !shouldBypassSSL("[::1]:443") {
		t.Fatal("expected IPv6 literal to bypass SSL interception")
	}
	if shouldBypassSSL("notexample.com") {
		t.Fatal("expected unrelated host not to bypass SSL interception")
	}

	sslBypassMutex.RLock()
	defer sslBypassMutex.RUnlock()
	if len(sslBypassList) != 3 {
		t.Fatalf("expected normalized bypass list to contain 3 entries, got %d: %v", len(sslBypassList), sslBypassList)
	}
}

func actionForPath(rawURL string, upstreamURL string) Action {
	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		return Action{Type: "continue"}
	}

	switch parsedURL.Path {
	case "/rewrite":
		return Action{
			Type:          "modify",
			URL:           upstreamURL + "/rewritten?source=proxy",
			Headers:       map[string]string{"X-Rewrite-Test": "1"},
			RemoveHeaders: []string{"X-Remove-Me"},
		}
	case "/rewrite-body":
		return Action{
			Type: "modify",
			URL:  upstreamURL + "/body-rewrite",
			Body: "rewritten body",
			Headers: map[string]string{
				"Content-Type": "text/plain",
			},
		}
	case "/mock":
		return Action{
			Type:       "mock",
			StatusCode: http.StatusAccepted,
			Headers:    map[string]string{"Content-Type": "text/plain", "X-Mocked-By": "forcesniff"},
			Body:       "mocked by test",
		}
	case "/drop":
		return Action{Type: "drop"}
	default:
		return Action{Type: "continue"}
	}
}

func marshalAction(t *testing.T, action Action) string {
	t.Helper()

	data, err := json.Marshal(action)
	if err != nil {
		t.Fatalf("failed to marshal action: %v", err)
	}
	return string(data)
}

func assertHTTPResponse(t *testing.T, response *http.Response, wantStatus int, wantBody string) {
	t.Helper()
	defer response.Body.Close()

	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("failed to read response body: %v", err)
	}

	if response.StatusCode != wantStatus {
		t.Fatalf("expected status %d, got %d", wantStatus, response.StatusCode)
	}
	if string(body) != wantBody {
		t.Fatalf("expected response body %q, got %q", wantBody, string(body))
	}
}

func reservePort(t *testing.T) int {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to reserve port: %v", err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

func waitForPortClosed(port int) bool {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		connection, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 100*time.Millisecond)
		if err != nil {
			return true
		}
		_ = connection.Close()
		time.Sleep(25 * time.Millisecond)
	}
	return false
}

func hasPath(rawURL string, wantPath string) bool {
	parsedURL, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return parsedURL.Path == wantPath
}

func decodedBodyPreview(t *testing.T, text string, encoded string) string {
	t.Helper()

	if encoded == "" {
		return text
	}
	body, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("failed to decode bodyBase64 preview: %v", err)
	}
	return string(body)
}

func TestResponseInterceptionHoldsUntilResume(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)

	port := reservePort(t)
	proxyURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("held-body"))
	}))
	defer upstream.Close()

	responseSeen := make(chan int64, 1)
	SetDartCallback(func(id int64, messageType string, payload string) {
		switch messageType {
		case "request":
			ResumeRequest(id, `{"type":"continue"}`)
		case "response":
			select {
			case responseSeen <- id:
			default:
			}
		case "pending_complete":
			// Request completion may arrive while the response is still held.
		case "response_final":
			// The final capture follows the response decision.
		default:
			t.Errorf("unexpected callback type %q", messageType)
		}
	})
	if err := StartProxyServer(port); err != nil {
		t.Fatal(err)
	}

	client := &http.Client{
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			DisableKeepAlives: true,
		},
		Timeout: 5 * time.Second,
	}
	result := make(chan error, 1)
	go func() {
		response, getErr := client.Get(upstream.URL + "/hold")
		if getErr != nil {
			result <- getErr
			return
		}
		defer response.Body.Close()
		body, readErr := io.ReadAll(response.Body)
		if readErr != nil {
			result <- readErr
			return
		}
		if response.StatusCode != http.StatusOK || string(body) != "held-body" {
			result <- fmt.Errorf("status %d body %q", response.StatusCode, body)
			return
		}
		result <- nil
	}()

	var responseID int64
	select {
	case responseID = <-responseSeen:
	case err := <-result:
		t.Fatalf("client finished before response hold: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for response callback")
	}

	select {
	case err := <-result:
		t.Fatalf("client finished while response was held: %v", err)
	case <-time.After(200 * time.Millisecond):
	}

	ResumeRequest(responseID, `{"type":"continue"}`)
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for held response to resume")
	}
}

func TestResponsePolicyPreservesLargeAndStreamingBodies(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)
	large := strings.Repeat("x", maxCapturedBodyPreviewBytes+10)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("X-Remove", "old")
		if req.URL.Path == "/stream" {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "data: untouched\n\n")
			return
		}
		if req.URL.Path == "/large" {
			w.Header().Set("Content-Length", fmt.Sprint(len(large)))
			_, _ = io.WriteString(w, large)
			return
		}
		w.Header().Set("ETag", `"old"`)
		_, _ = io.WriteString(w, "original")
	}))
	defer upstream.Close()
	observations := &callbackRecorder{}
	SetDartCallback(func(id int64, kind, payload string) {
		switch kind {
		case "request", "sse_event":
			ResumeRequest(id, `{"type":"continue"}`)
		case "response":
			var response ResponseData
			if err := json.Unmarshal([]byte(payload), &response); err != nil {
				t.Error(err)
				ResumeRequest(id, `{"type":"continue"}`)
				return
			}
			if !response.ResponseMutable || response.ResponseBodyWritable == response.BodyTruncated {
				t.Errorf("unexpected response interception flags: %#v", response)
			}
			ResumeRequest(id, `{"type":"hold","timeoutMs":1000,"preparedResponse":{"type":"modify","statusCode":201,"headers":{"X-Rewrite":"yes"},"removeHeaders":["X-Remove"],"replaceBody":true}}`)
			ResumeRequest(id, `{"type":"modify","headers":{"X-Manual":"yes"}}`)
		case "response_final", "response_observe":
			var response ResponseData
			if err := json.Unmarshal([]byte(payload), &response); err != nil {
				t.Error(err)
				return
			}
			observations.add(callbackEvent{ID: id, Type: kind, Response: &response})
		}
	})
	port := reservePort(t)
	if err := StartProxyServer(port); err != nil {
		t.Fatal(err)
	}
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	for _, item := range []struct {
		path, body string
		status     int
	}{
		{"/full", "", 201}, {"/large", large, 201}, {"/stream", "data: untouched\n\n", 200},
	} {
		response, err := client.Get(upstream.URL + item.path)
		if err != nil {
			t.Fatal(err)
		}
		if item.path != "/stream" && (response.Header.Get("X-Rewrite") != "yes" || response.Header.Get("X-Manual") != "yes" || response.Header.Get("X-Remove") != "") {
			t.Fatalf("rewritten response headers: %#v", response.Header)
		}
		if item.path == "/full" && (response.Header.Get("ETag") != "" || response.ContentLength != 0) {
			t.Fatalf("body replacement retained stale metadata: %#v", response.Header)
		}
		assertHTTPResponse(t, response, item.status, item.body)
	}
	observations.waitFor(t, "final empty response", func(event callbackEvent) bool {
		return event.Type == "response_final" && event.Response.StatusCode == 201 && event.Response.BodySize == 0
	})
	observations.waitFor(t, "read-only SSE response", func(event callbackEvent) bool {
		return event.Type == "response_observe" && event.Response.IsSSE && !event.Response.ResponseMutable
	})
}

func TestClientTLSRejectionIsCapturedAndSSLBypassPreservesServerTLS(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)
	installTestCaptureRoot(t)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "upstream TLS")
	}))
	defer upstream.Close()
	rejected := make(chan RequestData, 1)
	SetDartCallback(func(id int64, kind, payload string) {
		if kind == "request" || kind == "response" {
			ResumeRequest(id, `{"type":"continue"}`)
		}
		if kind != "request_observe" {
			return
		}
		var request RequestData
		if err := json.Unmarshal([]byte(payload), &request); err != nil {
			t.Error(err)
			return
		}
		if request.SourceProvenance["clientTlsFailure"] != nil {
			select {
			case rejected <- request:
			default:
			}
		}
	})
	port := reservePort(t)
	if err := StartProxyServer(port); err != nil {
		t.Fatal(err)
	}
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()},
	}
	client := &http.Client{Transport: transport, Timeout: 4 * time.Second}
	if response, err := client.Get(upstream.URL); err == nil {
		response.Body.Close()
		t.Fatal("the untrusted client accepted the interception certificate")
	}
	select {
	case request := <-rejected:
		if request.Host != "127.0.0.1" || request.Method != "CONNECT" {
			t.Fatalf("unexpected rejection capture: %#v", request)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("missing client TLS rejection capture")
	}
	if err := SetSSLBypass(`["127.0.0.1"]`); err != nil {
		t.Fatal(err)
	}
	bypass := upstream.Client().Transport.(*http.Transport).Clone()
	bypass.Proxy = http.ProxyURL(proxyURL)
	defer bypass.CloseIdleConnections()
	response, err := (&http.Client{Transport: bypass, Timeout: 4 * time.Second}).Get(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	if len(response.TLS.PeerCertificates) == 0 || !response.TLS.PeerCertificates[0].Equal(upstream.Certificate()) {
		t.Fatal("SSL Bypass did not preserve the origin certificate")
	}
	assertHTTPResponse(t, response, 200, "upstream TLS")
}

func TestWebSocketLiveRulesEditingAndInjection(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)
	t.Cleanup(func() { _ = SetWebSocketFrameRules("") })
	frames := make(chan WebSocketFrameData, 16)
	SetDartCallback(func(id int64, kind, payload string) {
		switch kind {
		case "request", "response":
			ResumeRequest(id, `{"type":"continue"}`)
		case "websocket_frame":
			frame := WebSocketFrameData{}
			if err := json.Unmarshal([]byte(payload), &frame); err != nil {
				t.Error(err)
				return
			}
			if frame.Direction == webSocketDirectionClientToServer && frame.Text == "rewritten" {
				ResumeRequest(id, `{"type":"modify","body":"edited"}`)
			} else {
				ResumeRequest(id, `{"type":"continue"}`)
			}
			frames <- frame
		}
	})
	if err := SetWebSocketFrameRules(`[{"id":"rewrite","host":"127.0.0.1","direction":"client_to_server","opcode":1,"pattern":"original","replacement":"rewritten"}]`); err != nil {
		t.Fatal(err)
	}
	upgrader := websocket.Upgrader{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		for {
			op, body, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if err := conn.WriteMessage(op, body); err != nil {
				return
			}
		}
	}))
	defer upstream.Close()
	port := reservePort(t)
	if err := StartProxyServer(port); err != nil {
		t.Fatal(err)
	}
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	dialer := &websocket.Dialer{Proxy: http.ProxyURL(proxyURL), HandshakeTimeout: 5 * time.Second}
	conn, _, err := dialer.Dial("ws://"+strings.TrimPrefix(upstream.URL, "http://"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err := conn.WriteMessage(websocket.TextMessage, []byte("original")); err != nil {
		t.Fatal(err)
	}
	op, data, err := conn.ReadMessage()
	if err != nil || op != websocket.TextMessage || string(data) != "edited" {
		t.Fatalf("upstream echo after rule and breakpoint: op=%d data=%q err=%v", op, data, err)
	}
	var frame WebSocketFrameData
	select {
	case frame = <-frames:
		if frame.RequestID == 0 || frame.Text != "rewritten" {
			t.Fatalf("unexpected captured frame: %#v", frame)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no WebSocket frame observed")
	}
	if !SendWebSocketMessage(frame.RequestID, webSocketDirectionClientToServer, websocket.TextMessage, base64.StdEncoding.EncodeToString([]byte("replayed"))) {
		t.Fatal("could not send to the active WebSocket connection")
	}
	op, data, err = conn.ReadMessage()
	if err != nil || op != websocket.TextMessage || string(data) != "replayed" {
		t.Fatalf("upstream echo after injection: op=%d data=%q err=%v", op, data, err)
	}
}

func TestLocalReverseProxyEntryCapturesOriginRequests(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)
	installTestCaptureRoot(t)
	reverseProxyRulesMu.Lock()
	previous := reverseProxyRules
	reverseProxyRulesMu.Unlock()
	t.Cleanup(func() {
		reverseProxyRulesMu.Lock()
		reverseProxyRules = previous
		reverseProxyRulesMu.Unlock()
	})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.URL.RequestURI())
	})
	httpUpstream := httptest.NewServer(handler)
	defer httpUpstream.Close()
	httpsUpstream := httptest.NewTLSServer(handler)
	defer httpsUpstream.Close()
	rules, _ := json.Marshal([]ReverseProxyRule{
		{ID: "http", Enabled: true, LocalEntry: true, MatchHost: "127.0.0.1", MatchPathPrefix: "/__forcesniff/http", MatchScheme: "http", TargetURL: httpUpstream.URL + "/api"},
		{ID: "https", Enabled: true, LocalEntry: true, MatchHost: "127.0.0.1", MatchPathPrefix: "/__forcesniff/https", MatchScheme: "http", TargetURL: httpsUpstream.URL + "/api"},
	})
	if err := SetReverseProxyRules(string(rules)); err != nil {
		t.Fatal(err)
	}
	observed := &callbackRecorder{}
	SetDartCallback(func(id int64, event, payload string) {
		switch event {
		case "request":
			req := &RequestData{}
			if err := json.Unmarshal([]byte(payload), req); err != nil {
				t.Error(err)
			} else {
				observed.add(callbackEvent{ID: id, Type: event, Request: req})
			}
			ResumeRequest(id, `{"type":"continue"}`)
		case "response":
			ResumeRequest(id, `{"type":"continue"}`)
		}
	})
	port := reservePort(t)
	if err := StartProxyServer(port); err != nil {
		t.Fatal(err)
	}
	runtimeProxyGateway.mu.Lock()
	runtimeProxyGateway.httpTransport.RegisterProtocol("https", httpsUpstream.Client().Transport)
	if runtimeProxyGateway.http3Transport != nil {
		_ = runtimeProxyGateway.http3Transport.Close()
		runtimeProxyGateway.http3Transport = nil
	}
	runtimeProxyGateway.mu.Unlock()
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 5 * time.Second}
	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	for _, scheme := range []string{"http", "https"} {
		path := "/__forcesniff/" + scheme + "/items?enabled=1"
		response, err := client.Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		assertHTTPResponse(t, response, 200, "/api/items?enabled=1")
		observed.waitFor(t, "captured local reverse proxy request", func(event callbackEvent) bool {
			return event.Request.URL == base+path
		})
	}
	trusted := x509.NewCertPool()
	root := mitmProxy.GetCertificate()
	trusted.AddCert(&root)
	secureTransport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: trusted}, DisableKeepAlives: true}
	defer secureTransport.CloseIdleConnections()
	secureClient := &http.Client{Transport: secureTransport, Timeout: 5 * time.Second}
	secureURL := fmt.Sprintf("https://127.0.0.1:%d/__forcesniff/https/tls?enabled=1", port)
	secureResponse, err := secureClient.Get(secureURL)
	if err != nil {
		t.Fatal(err)
	}
	if secureResponse.TLS == nil {
		t.Fatal("local client did not negotiate TLS")
	}
	assertHTTPResponse(t, secureResponse, 200, "/api/tls?enabled=1")
	observed.waitFor(t, "captured request from HTTPS reverse entry", func(event callbackEvent) bool {
		return event.Request.URL == base+"/__forcesniff/https/tls?enabled=1"
	})
	if err := SetSSLBypass(`["127.0.0.1"]`); err != nil {
		t.Fatal(err)
	}
	defer SetSSLBypass(`[]`)
	for _, entry := range []struct {
		name   string
		client *http.Client
		url    string
	}{
		{"plain", client, base + "/__forcesniff/http/bypassed?enabled=1"},
		{"tls", secureClient, fmt.Sprintf("https://127.0.0.1:%d/__forcesniff/http/bypassed?enabled=1", port)},
	} {
		t.Run("SSL bypass preserves local "+entry.name+" entry", func(t *testing.T) {
			response, err := entry.client.Get(entry.url)
			if err != nil {
				t.Fatal(err)
			}
			assertHTTPResponse(t, response, 200, "/api/bypassed?enabled=1")
		})
	}
	unmatched, err := client.Get(base + "/other")
	if err != nil {
		t.Fatal(err)
	}
	defer unmatched.Body.Close()
	if unmatched.StatusCode != 400 {
		t.Fatalf("unmatched origin status %d", unmatched.StatusCode)
	}
}

func TestStreamingResponseHeadersArriveBeforeBodyEnds(t *testing.T) {
	for _, name := range []string{"download", "sse"} {
		t.Run(name, func(t *testing.T) {
			resetProxyStateForTest()
			t.Cleanup(resetProxyStateForTest)
			release := make(chan struct{})
			defer func() {
				select {
				case <-release:
				default:
					close(release)
				}
			}()
			const size = 10 * 1024 * 1024
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if name == "sse" {
					w.Header().Set("Content-Type", "text/event-stream")
				} else {
					w.Header().Set("Content-Length", strconv.Itoa(size))
				}
				w.Header().Set("X-Test-Response", name)
				w.WriteHeader(202)
				w.(http.Flusher).Flush()
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
				if name == "sse" {
					_, _ = io.WriteString(w, "data: test\n\n")
				} else {
					_, _ = io.Copy(w, strings.NewReader(strings.Repeat("x", size)))
				}
			}))
			defer func() { upstream.CloseClientConnections(); upstream.Close() }()
			observed := &callbackRecorder{}
			SetDartCallback(func(id int64, event, payload string) {
				switch event {
				case "request", "sse_event", "response":
					ResumeRequest(id, `{"type":"continue"}`)
				}
				if event == "response_headers" || event == "response_observe" || event == "response_final" {
					data := &ResponseData{}
					if err := json.Unmarshal([]byte(payload), data); err != nil {
						t.Error(err)
						return
					}
					observed.add(callbackEvent{ID: id, Type: event, Response: data})
				}
			})
			port := reservePort(t)
			if err := StartProxyServer(port); err != nil {
				t.Fatal(err)
			}
			proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
			transport := &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}
			defer transport.CloseIdleConnections()
			client := &http.Client{Transport: transport, Timeout: 8 * time.Second}
			done := make(chan error, 1)
			go func() {
				r, err := client.Get(upstream.URL)
				if err == nil {
					defer r.Body.Close()
					_, err = io.Copy(io.Discard, r.Body)
				}
				done <- err
			}()
			var id int64
			observed.waitFor(t, "early response headers", func(event callbackEvent) bool {
				if event.Type != "response_headers" {
					return false
				}
				id = event.ID
				return event.Response.StatusCode == 202 &&
					event.Response.BodySize == 0 && event.Response.IsSSE == (name == "sse")
			})
			select {
			case err := <-done:
				t.Fatalf("response finished before upstream released: %v", err)
			default:
			}
			close(release)
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			observed.waitFor(t, "completed response with the same ID", func(event callbackEvent) bool {
				return event.ID == id && event.Type != "response_headers" &&
					event.Response.StatusCode == 202 && event.Response.BodySize > 0
			})
		})
	}
}

func TestResponsePolicyRewritesLoopbackHTTPS(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)
	ca := installTestCaptureRoot(t)
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.TLS == nil {
			t.Error("origin did not receive TLS")
		}
		w.Header().Set("X-Original", "yes")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"from":"upstream"}`)
	}))
	defer upstream.Close()
	SetDartCallback(func(id int64, kind, payload string) {
		switch kind {
		case "request":
			ResumeRequest(id, `{"type":"continue"}`)
		case "response":
			var response ResponseData
			if err := json.Unmarshal([]byte(payload), &response); err != nil || !response.ResponseMutable || !response.ResponseBodyWritable {
				t.Errorf("response could not be mutated: %v, %s", err, payload)
			}
			ResumeRequest(id, `{"type":"modify","statusCode":201,"headers":{"X-Rewrite":"yes"},"removeHeaders":["X-Original"],"body":"{\"from\":\"rewrite\"}"}`)
		}
	})
	port := reservePort(t)
	if err := StartProxyServer(port); err != nil {
		t.Fatal(err)
	}
	// Trust the fixture's certificate in this test transport only.
	runtimeProxyGateway.mu.Lock()
	runtimeProxyGateway.httpTransport.RegisterProtocol("https", upstream.Client().Transport)
	if runtimeProxyGateway.http3Transport != nil {
		_ = runtimeProxyGateway.http3Transport.Close()
		runtimeProxyGateway.http3Transport = nil
	}
	runtimeProxyGateway.mu.Unlock()
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost"}, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 8 * time.Second}
	response, err := client.Get(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	if response.TLS == nil || response.Header.Get("X-Rewrite") != "yes" || response.Header.Get("X-Original") != "" {
		t.Fatalf("unexpected downstream response: %#v", response)
	}
	assertHTTPResponse(t, response, 201, `{"from":"rewrite"}`)

	dialer, err := xproxy.SOCKS5("tcp", proxyURL.Host, nil, xproxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	socksTransport := &http.Transport{
		DialContext:       dialer.(xproxy.ContextDialer).DialContext,
		TLSClientConfig:   transport.TLSClientConfig.Clone(),
		DisableKeepAlives: true,
	}
	defer socksTransport.CloseIdleConnections()
	socksClient := &http.Client{Transport: socksTransport, Timeout: 8 * time.Second}
	response, err = socksClient.Get(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	if response.TLS == nil || response.Header.Get("X-Rewrite") != "yes" {
		t.Fatalf("unexpected SOCKS5 downstream response: %#v", response)
	}
	assertHTTPResponse(t, response, 201, `{"from":"rewrite"}`)
}

func resetProxyStateForTest() {
	StopProxyServer()
	ClearDartCallback()
	pendingRequests = sync.Map{}

	cacheMutex.Lock()
	requestCache = nil
	responseCache = nil
	cacheMutex.Unlock()

	sslBypassMutex.Lock()
	sslBypassList = nil
	sslBypassMutex.Unlock()

	upstreamProxyMutex.Lock()
	upstreamProxyURL = ""
	upstreamProxyMutex.Unlock()

	upstreamProxyBypassMutex.Lock()
	upstreamProxyBypassList = nil
	upstreamProxyBypassMutex.Unlock()
	resetClientHelloFingerprintsForTest()

	requestInterceptionMu.Lock()
	requestInterceptionEnabled = true
	requestInterceptionMu.Unlock()

	resetTrafficPolicyEngineForTest()
}

func TestApplyBodyOpsRequestSetThenReplace(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "https://api.example.com/orders", strings.NewReader("original"))
	action := Action{
		Type: "modify",
		Body: `{"vip":false}`,
		BodyOps: []BodyOp{
			{Op: "set", Target: "request", Body: `{"vip":false,"ok":true}`},
			{Op: "replace", Target: "request", Find: `"vip":false`, Replace: `"vip":true`},
			{Op: "replace", Target: "response", Find: "ok", Replace: "NO"},
		},
	}
	applyModifyActionToRequest(rawHTTPRequestAdapter{req: req}, action)
	got := rawHTTPRequestAdapter{req: req}.body()
	if string(got) != `{"vip":true,"ok":true}` {
		t.Fatalf("request body = %s", got)
	}
	if req.Header.Get("Content-Length") != fmt.Sprintf("%d", len(got)) {
		t.Fatalf("content length = %s", req.Header.Get("Content-Length"))
	}
}

func TestApplyBodyOpsResponseReplaceUpdatesContentLength(t *testing.T) {
	header := make(http.Header)
	header.Set("Content-Length", "3")
	got := applyResponseBodyOps([]byte(`{"vip":false}`), header, []BodyOp{
		{Op: "replace", Target: "request", Find: "vip", Replace: "nope"},
		{Op: "replace", Target: "response", Find: `"vip":false`, Replace: `"vip":true`},
	})
	if string(got) != `{"vip":true}` {
		t.Fatalf("response body = %s", got)
	}
	if header.Get("Content-Length") != fmt.Sprintf("%d", len(got)) {
		t.Fatalf("content length = %s", header.Get("Content-Length"))
	}
}

func TestApplyBodyOpsRegexCapture(t *testing.T) {
	got := applyBodyOps([]byte(`{"price":12}`), []BodyOp{
		{Op: "replace", Find: `"price":(\d+)`, Replace: "$1", Regex: true},
	})
	if string(got) != "{12}" {
		t.Fatalf("regex replace = %s", got)
	}
}

func TestApplyBodyOpsSkipsInvalidRegex(t *testing.T) {
	got := applyBodyOps([]byte("alpha"), []BodyOp{
		{Op: "replace", Find: "(", Replace: "x", Regex: true},
		{Op: "replace", Find: "a", Replace: "b"},
	})
	if string(got) != "blphb" {
		t.Fatalf("body after skipped regex = %s", got)
	}
}

func TestRewriteMockIgnoresBodyOps(t *testing.T) {
	response := buildMockResponse(Action{
		Type:       "mock",
		StatusCode: 200,
		Body:       `{"vip":false}`,
		BodyOps: []BodyOp{
			{Op: "replace", Target: "response", Find: `"vip":false`, Replace: `"vip":true`},
		},
	})
	if string(response.Body) != `{"vip":false}` {
		t.Fatalf("mock body = %s", response.Body)
	}
}
