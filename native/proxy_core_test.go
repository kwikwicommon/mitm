package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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

func TestNativeCallbackStateRejectsStaleGeneration(t *testing.T) {
	state := newNativeCallbackState()
	firstGeneration := state.set(100)
	secondGeneration := state.set(200)

	if _, ok := state.begin(firstGeneration); ok {
		t.Fatal("expected stale callback generation to be rejected")
	}
	ptr, ok := state.begin(secondGeneration)
	if !ok {
		t.Fatal("expected active callback generation to begin")
	}
	if ptr != 200 {
		t.Fatalf("expected callback pointer 200, got %d", ptr)
	}
	state.end()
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

func TestLegacyCachesAreBounded(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)

	for i := 0; i < legacyCacheLimit+5; i++ {
		cacheRequestData(RequestData{ID: int64(i)})
		cacheResponseData(ResponseData{RequestID: int64(i)})
	}

	cacheMutex.Lock()
	requestCount := len(requestCache)
	responseCount := len(responseCache)
	firstRequestID := requestCache[0].ID
	firstResponseID := responseCache[0].RequestID
	cacheMutex.Unlock()

	if requestCount != legacyCacheLimit {
		t.Fatalf("expected request cache limit %d, got %d", legacyCacheLimit, requestCount)
	}
	if responseCount != legacyCacheLimit {
		t.Fatalf("expected response cache limit %d, got %d", legacyCacheLimit, responseCount)
	}
	if firstRequestID != 5 || firstResponseID != 5 {
		t.Fatalf("expected oldest cache entries to be evicted, got request %d response %d", firstRequestID, firstResponseID)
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
