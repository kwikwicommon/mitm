package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	airuntime "github.com/kwikwicommon/uni_ai_base/runtime"
	"github.com/kwikwicommon/uni_ai_base/safety"
	"github.com/kwikwicommon/uni_ai_base/service"
)

func TestLiveDeepSeekAnalyzesRealProxyCapture(t *testing.T) {
	apiKey := strings.TrimSpace(os.Getenv("FORCESNIFF_LIVE_AI_API_KEY"))
	if apiKey == "" {
		t.Skip("FORCESNIFF_LIVE_AI_API_KEY is not set")
	}
	model := strings.TrimSpace(os.Getenv("FORCESNIFF_LIVE_AI_MODEL"))
	if model == "" {
		model = "deepseek-v4-flash"
	}

	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)
	port := reservePort(t)
	proxyURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if request.URL.Path == "/fail" {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"database unavailable"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer upstream.Close()

	recorder := &callbackRecorder{}
	SetDartCallback(func(id int64, messageType string, payload string) {
		switch messageType {
		case "request":
			var request RequestData
			if json.Unmarshal([]byte(payload), &request) != nil {
				ResumeRequest(id, `{"type":"continue"}`)
				return
			}
			recorder.add(callbackEvent{ID: id, Type: messageType, Request: &request})
			ResumeRequest(id, `{"type":"continue"}`)
		case "response":
			var response ResponseData
			if json.Unmarshal([]byte(payload), &response) == nil {
				recorder.add(callbackEvent{ID: id, Type: messageType, Response: &response})
			}
			ResumeRequest(id, `{"type":"continue"}`)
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
	const captureSecret = "live-capture-secret-1234567890"
	for _, path := range []string{"/ok", "/fail"} {
		request, requestErr := http.NewRequest(http.MethodGet, upstream.URL+path, nil)
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		request.Header.Set("Authorization", "Bearer "+captureSecret)
		response, requestErr := client.Do(request)
		if requestErr != nil {
			t.Fatal(requestErr)
		}
		wantStatus := http.StatusOK
		if path == "/fail" {
			wantStatus = http.StatusServiceUnavailable
		}
		assertHTTPResponse(t, response, wantStatus, map[string]string{
			"/ok":   `{"status":"ok"}`,
			"/fail": `{"error":"database unavailable"}`,
		}[path])
	}

	okRequest := recorder.waitFor(t, "captured successful request", func(event callbackEvent) bool {
		return event.Request != nil && hasPath(event.Request.URL, "/ok")
	})
	failRequest := recorder.waitFor(t, "captured failed request", func(event callbackEvent) bool {
		return event.Request != nil && hasPath(event.Request.URL, "/fail")
	})
	okResponse := recorder.waitFor(t, "captured successful response", func(event callbackEvent) bool {
		return event.Response != nil && event.ID == okRequest.ID
	})
	failResponse := recorder.waitFor(t, "captured failed response", func(event callbackEvent) bool {
		return event.Response != nil && event.ID == failRequest.ID
	})
	StopProxyServer()

	requests := []any{
		liveCapturedRequestContext(t, okRequest, okResponse),
		liveCapturedRequestContext(t, failRequest, failResponse),
	}
	contextBlocks := []airuntime.ContextBlock{
		{
			ID:    "request-ledger",
			Kind:  "sniff.request_ledger",
			Title: "Sanitized Request Ledger snapshot",
			Data:  map[string]any{"requests": requests},
		},
		{
			ID:    "capture-session-live",
			Kind:  "sniff.capture_session",
			Title: "Live Capture Session summary",
			Data: map[string]any{
				"requestCount":       2,
				"statusDistribution": map[string]any{"200": 1, "503": 1},
			},
		},
		{
			ID:    fmt.Sprintf("contract-%d", failRequest.ID),
			Kind:  "sniff.contract",
			Title: "Contract context for failed request",
			Data: map[string]any{
				"requestId": fmt.Sprintf("capture-%d", failRequest.ID),
				"status":    "mismatch",
				"violations": []any{
					map[string]any{"message": "Expected a successful response but received 503"},
				},
			},
		},
	}
	encodedContext, err := json.Marshal(contextBlocks)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encodedContext), captureSecret) {
		t.Fatal("captured authorization value crossed the AI context boundary")
	}

	config := airuntime.ProviderConfig{
		ProviderType: "deepseek",
		Model:        model,
		APIBaseURL:   strings.TrimSpace(os.Getenv("FORCESNIFF_LIVE_AI_BASE_URL")),
		APIKey:       apiKey,
		TimeoutMs:    180000,
		MaxTokens:    512,
	}
	runService := service.New(trafficToolProvider{})
	events := make(chan airuntime.Event, 256)
	runService.Init(func(raw string) {
		var event airuntime.Event
		if json.Unmarshal([]byte(raw), &event) == nil {
			events <- event
		}
	})
	const runID = "live-deepseek-capture-agent"
	request := airuntime.RunRequest{
		RunID:         runID,
		Mode:          airuntime.ModeAgent,
		Task:          "sniff.explain_failure",
		Provider:      config,
		Input:         "Call search_requests with status 503, then call get_error_context for the matching request. Explain the failure using only those tool results.",
		ContextBlocks: contextBlocks,
		Policy: airuntime.PolicyPack{
			ReadOnly:        true,
			RequireApproval: false,
			Environment:     airuntime.EnvSnapshot,
			MaxTurns:        6,
		},
		Tools: airuntime.ToolPack{Allowed: []string{
			"search_requests",
			"get_error_context",
		}},
		Metadata: map[string]any{
			"providerId":          "live-deepseek",
			"contextSnapshotId":   "live-proxy-capture",
			"productInstructions": "Analyze ForceSniff captures through read-only tools. Always perform the requested tool calls before answering.",
		},
	}
	requestJSON, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if err := runService.StartRun(string(requestJSON)); err != nil {
		t.Fatal(err)
	}

	deadline := time.NewTimer(3 * time.Minute)
	defer deadline.Stop()
	defer runService.Shutdown()
	for {
		select {
		case event := <-events:
			if event.RunID != runID {
				continue
			}
			switch event.Type {
			case airuntime.EventApprovalRequired:
				t.Fatal("read-only snapshot tools unexpectedly required approval")
			case airuntime.EventRunFailed:
				t.Fatalf("capture Agent failed with code %q: %s", event.ErrorCode, event.Message)
			case airuntime.EventRunCancelled:
				t.Fatal("capture Agent was cancelled")
			case airuntime.EventRunCompleted:
				assertLiveCaptureAgentResult(t, event.Result)
				return
			}
		case <-deadline.C:
			t.Fatal("timed out waiting for capture Agent completion")
		}
	}
}

func liveCapturedRequestContext(
	t *testing.T,
	requestEvent callbackEvent,
	responseEvent callbackEvent,
) map[string]any {
	t.Helper()
	request := requestEvent.Request
	response := responseEvent.Response
	context := map[string]any{
		"id":              fmt.Sprintf("capture-%d", requestEvent.ID),
		"method":          request.Method,
		"url":             request.URL,
		"host":            request.Host,
		"path":            request.Path,
		"timestamp":       request.Timestamp.UTC().Format(time.RFC3339Nano),
		"requestHeaders":  liveHeaderMap(request.Headers),
		"statusCode":      response.StatusCode,
		"responseHeaders": liveHeaderMap(response.Headers),
		"durationMs":      response.Duration,
		"responseBodyAnalysis": map[string]any{
			"preview":   decodedBodyPreview(t, response.Body, response.BodyBase64),
			"sizeBytes": response.BodySize,
			"truncated": response.BodyTruncated,
		},
	}
	if response.StatusCode >= 500 {
		context["error"] = "upstream service returned an error response"
	}
	sanitized, _ := safety.RedactSensitiveMap(context)
	return sanitized
}

func liveHeaderMap(headers map[string]string) map[string]any {
	result := make(map[string]any, len(headers))
	for name, value := range headers {
		result[name] = value
	}
	return result
}

func assertLiveCaptureAgentResult(t *testing.T, result *airuntime.RunResult) {
	t.Helper()
	if result == nil || strings.TrimSpace(result.Text) == "" {
		t.Fatal("capture Agent returned an empty result")
	}
	toolNames := make(map[string]bool, len(result.ToolCalls))
	for _, call := range result.ToolCalls {
		toolNames[call.ToolName] = true
	}
	if !toolNames["search_requests"] || !toolNames["get_error_context"] {
		t.Fatalf("capture Agent did not execute both required tools: %#v", toolNames)
	}
	if !strings.Contains(result.Text, "503") {
		t.Fatalf("capture Agent answer did not identify the 503 failure: %q", result.Text)
	}
	if result.Usage.TotalTokens <= 0 || result.LatencyMs <= 0 {
		t.Fatal("capture Agent did not report usage and latency")
	}
	if strings.TrimSpace(result.AuditID) == "" {
		t.Fatal("capture Agent did not report an audit id")
	}
	if result.ContextSnapshotID != "live-proxy-capture" {
		t.Fatalf("unexpected context snapshot id: %q", result.ContextSnapshotID)
	}
}
