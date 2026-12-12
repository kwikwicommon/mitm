package mitm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"testing"

	"github.com/lqqyt2423/go-mitmproxy/proxy"
)

func TestPublishedPolicyRejectsInvalidNetworkAndPinsFlowRevision(t *testing.T) {
	resetPublishedPolicyForTest(t)
	evaluator := func(input map[string]any) (map[string]any, error) {
		bundle := input["ruleAssets"].(map[string]any)
		header := bundle["fixtureHeader"].(string)
		report := map[string]any{"finalAction": map[string]any{"sourceStage": "passThrough"}}
		return map[string]any{"report": report, "responseAction": map[string]any{
			"type": "modify", "headers": map[string]string{"X-Policy-Fixture": header},
		}}, nil
	}
	first, err := PublishPolicy(`{"schemaVersion":1,"ruleAssets":{"fixtureHeader":"first","scripts":[{"enabled":true,"phase":"response"}]},"network":{"dnsOverrides":{"fixture.test":"127.0.0.2"}}}`, evaluator)
	if err != nil {
		t.Fatal(err)
	}
	addon := &ForceSniffAddon{}
	target, _ := url.Parse("http://fixture.test/example")
	flow := &proxy.Flow{Request: &proxy.Request{
		Method: http.MethodGet, URL: target, Proto: "HTTP/1.1", Header: make(http.Header),
	}}
	addon.Request(flow)
	flow.Response = &proxy.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: []byte("fixture")}
	invalid := `{"schemaVersion":1,"ruleAssets":{},"network":{"dnsOverrides":{"fixture.test":"invalid-address"}}}`
	if _, err := PublishPolicy(invalid, evaluator); err == nil || activePolicy.Load().Revision != first.Revision {
		t.Fatalf("invalid activation changed live policy: %v", err)
	}
	second, err := PublishPolicy(`{"schemaVersion":1,"ruleAssets":{"fixtureHeader":"second","scripts":[{"enabled":true,"phase":"response"}]},"network":{"dnsOverrides":{"fixture.test":"127.0.0.3"}}}`, evaluator)
	if err != nil || second.Revision == first.Revision {
		t.Fatalf("unexpected second activation: %+v, %v", second, err)
	}
	addon.Response(flow)
	if got := flow.Response.Header.Get("X-Policy-Fixture"); got != "first" {
		t.Fatalf("in-flight response used the wrong rule version: %q", got)
	}
	if got := engineForContext(nil).LookupDNSOverride("fixture.test"); got != "127.0.0.3" {
		t.Fatalf("new flows would use the wrong DNS policy: %q", got)
	}
}

func TestPublishedPolicyInputDistinguishesRequestAndResponseBodyCompleteness(t *testing.T) {
	var inputs []map[string]any
	program := &publishedPolicy{
		requestRules: true,
		responseRules: true,
		evaluate: func(input map[string]any) (map[string]any, error) {
			inputs = append(inputs, input)
			return map[string]any{}, nil
		},
	}
	request := RequestData{
		ID: 17, Method: http.MethodPost, URL: "https://fixture.test",
		BodySize: len("fixture"),
	}
	snapshot := requestPolicyView(request, []byte("fixture"))
	program.decide(snapshot, "request", false, false)
	response := ResponseData{RequestID: request.ID, BodyTruncated: true}
	program.decide(responsePolicyView(snapshot, response, []byte("preview"), false), "response", false, false)
	response.BodyTruncated = false
	program.decide(responsePolicyView(snapshot, response, []byte("complete"), true), "response", true, true)
	for index, wantResponse := range []bool{false, false, true} {
		input := inputs[index]
		if input["requestTextComplete"] != true || input["responseTextComplete"] != wantResponse {
			t.Fatalf("input %d had unexpected body completeness: %v", index, input)
		}
	}
}

func TestPublishedBreakpointsResolveOnceAcrossTimeoutCancelAndStop(t *testing.T) {
	resetPublishedPolicyForTest(t)
	type outcome struct {
		event  breakpointEvent
		action Action
	}
	program := &publishedPolicy{PolicyActivation: PolicyActivation{Revision: "fixture"},
		config: publishedPolicyConfig{BreakpointTimeoutMS: 1000, BreakpointTimeoutAction: "continue"}}
	holds := make(chan breakpointEvent, 1)
	finished := make(chan breakpointCompletion, 4)
	SetRuntimeEventSink(func(_ int64, kind, data string) bool {
		if kind == "pending_complete" {
			var completion breakpointCompletion
			if json.Unmarshal([]byte(data), &completion) == nil {
				finished <- completion
			}
		}
		return true
	})
	start := func(ctx context.Context, id int64, phase string) <-chan outcome {
		done := make(chan outcome, 1)
		go func() {
			var pending breakpointEvent
			action := program.hold(ctx, id, phase, "fixture-rule", func(event *breakpointEvent) bool {
				pending = *event
				holds <- pending
				return true
			})
			done <- outcome{pending, action}
		}()
		return done
	}
	done := start(context.Background(), 111, "request")
	first := <-holds
	if ok, err := ResolveBreakpoint(111, first.DecisionID+1, `{"type":"continue"}`); ok || err != nil {
		t.Fatalf("a stale token resolved the breakpoint: %v, %v", ok, err)
	}
	if ok, err := ResolveBreakpoint(111, first.DecisionID, `{"type":"continue"}`); !ok || err != nil {
		t.Fatalf("the active token failed: %v, %v", ok, err)
	}
	if result := <-done; result.action.Type != "continue" || result.event.RuleID != "fixture-rule" {
		t.Fatalf("unexpected request decision: %+v", result)
	}
	if completion := <-finished; completion.Reason != "action" || completion.PolicyRevision != "fixture" {
		t.Fatalf("unexpected completion: %+v", completion)
	}
	if ok, err := ResolveBreakpoint(111, first.DecisionID, `{"type":"drop"}`); ok || err != nil {
		t.Fatalf("duplicate resolution was accepted: %v, %v", ok, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done = start(ctx, 111, "response")
	second := <-holds
	if second.DecisionID == first.DecisionID {
		t.Fatal("request and response reused the same decision token")
	}
	cancel()
	if result := <-done; result.action.Type != "drop" || (<-finished).Reason != "cancelled" {
		t.Fatalf("request cancellation did not dismiss the hold: %+v", result)
	}

	done = start(context.Background(), 112, "sse_event")
	<-holds
	releasePublishedBreakpoints("stopped")
	if result := <-done; result.action.Type != "continue" || (<-finished).Reason != "stopped" {
		t.Fatalf("stop did not release the stream hold: %+v", result)
	}

	program.config.BreakpointTimeoutMS = 2
	program.config.BreakpointTimeoutAction = "drop"
	done = start(context.Background(), 113, "request")
	<-holds
	if result := <-done; result.action.Type != "drop" || (<-finished).Reason != "timeout" {
		t.Fatalf("timeout did not apply the published default: %+v", result)
	}
}

func TestPublishedStreamRulesApplyInConfigurationOrder(t *testing.T) {
	resetPublishedPolicyForTest(t)
	sseRules := []SSERewriteRule{
		{ID: "first", DataPattern: "seed", ReplaceData: "middle"},
		{ID: "second", DataPattern: "middle", ReplaceData: "end"},
	}
	webSocketRules := []WebSocketFrameRule{
		{ID: "first", Pattern: "seed", Replacement: "middle"},
		{ID: "second", Pattern: "middle", Replacement: "end"},
	}
	program := &publishedPolicy{
		PolicyActivation: PolicyActivation{Revision: "stream-revision"},
		network:          publishedNetworkPolicy{sse: sseRules, websocket: webSocketRules},
	}
	ctx := contextWithPolicy(context.Background(), program)
	var message SSEEventData
	SetRuntimeEventSink(func(_ int64, kind, data string) bool {
		if kind == "sse_event" {
			return json.Unmarshal([]byte(data), &message) == nil
		}
		return true
	})
	rendered, err := processStreamingSSEEvent(7, sseEvent{data: "seed", hasData: true}, sseRules, ctx)
	if err != nil || string(rendered) != "data: end\n\n" || message.PolicyRevision != program.Revision ||
		!reflect.DeepEqual(message.MatchedRuleIDs, []string{"first", "second"}) {
		t.Fatalf("SSE observed the wrong rule order: %q, %+v, %v", rendered, message, err)
	}
	frame := &webSocketFrame{opcode: 1, fin: true, payload: []byte("seed")}
	dropped, err := applyWebSocketFrameRulesWithContext(ctx, "fixture.test", "client_to_server", frame)
	if dropped || err != nil || string(frame.payload) != "end" ||
		!reflect.DeepEqual(frame.matchedRules, []string{"first", "second"}) {
		t.Fatalf("WebSocket observed the wrong rule order: %+v, %v", frame, err)
	}
}

func resetPublishedPolicyForTest(t *testing.T) {
	t.Helper()
	activePolicy.Store(nil)
	t.Cleanup(func() {
		ClearRuntimeEventSink()
		if policy := activePolicy.Swap(nil); policy != nil {
			policy.transports.stop()
		}
	})
}

func TestPublishedResponseCandidateControlsBothIngressPaths(t *testing.T) {
	request := RequestData{ID: 87, Method: "GET", URL: "https://fixture.test/download"}
	input := requestPolicyView(request, nil)
	header := http.Header{"Content-Type": {"application/x-ndjson"}}
	for _, match := range []bool{false, true} {
		program := &publishedPolicy{responseRules: true,
			evaluate: func(args map[string]any) (map[string]any, error) {
				if args["phase"] == "responseCandidate" {
					return map[string]any{"needsBuffer": match}, nil
				}
				return map[string]any{"responseAction": map[string]any{
					"type": "modify", "headers": map[string]string{"X-Rule": "applied"},
				}}, nil
			},
		}
		meta := &flowMetadata{reqID: request.ID, policyRequest: input, program: program}
		if needsBufferedResponse(meta, &proxy.Response{StatusCode: 200, Header: header}) != match {
			t.Fatalf("unexpected TCP response buffering, candidate=%v", match)
		}
		req, _ := http.NewRequest(request.Method, request.URL, nil)
		res := &http.Response{StatusCode: 200, Header: header.Clone(), ContentLength: -1, Body: http.NoBody}
		if _, err := preparePublishedHTTP3Response(req, request.ID, input, res, program); err != nil {
			t.Fatal(err)
		}
		if (res.Header.Get("X-Rule") == "applied") != match {
			t.Fatalf("unexpected HTTP/3 response mutation, candidate=%v", match)
		}
	}
}
