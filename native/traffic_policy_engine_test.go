package mitm

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestTrafficPolicyEngineRecordsThrottleAndDNSOverride(t *testing.T) {
	engine := NewTrafficPolicyEngine()
	trace := newTrafficPolicyTrace()

	if err := engine.SetThrottleConfig(`{"enabled":true,"name":"Regression","uploadKbps":1000000,"downloadKbps":1000000,"latencyMs":0}`); err != nil {
		t.Fatalf("failed to set throttle config: %v", err)
	}
	if err := engine.SetDNSOverrides(`{"api.example.test":"127.0.0.2"}`); err != nil {
		t.Fatalf("failed to set DNS overrides: %v", err)
	}

	resolved := engine.ResolveDialAddress("api.example.test:443", trace)
	if !resolved.Applied {
		t.Fatal("expected DNS override to be applied")
	}
	if resolved.ResolvedAddress != "127.0.0.2:443" {
		t.Fatalf("expected overridden dial address, got %q", resolved.ResolvedAddress)
	}
	if resolved.ServerName != "api.example.test" {
		t.Fatalf("expected original server name to be preserved, got %q", resolved.ServerName)
	}

	if err := engine.ApplyRequestThrottle(1024, trace, ""); err != nil {
		t.Fatalf("request throttle failed: %v", err)
	}

	responseBody := []byte("response payload")
	resp := &http.Response{
		Header:        http.Header{"Content-Type": []string{"application/octet-stream"}},
		Body:          io.NopCloser(bytes.NewReader(responseBody)),
		ContentLength: int64(len(responseBody)),
	}
	if err := engine.ApplyResponseThrottle(resp, trace, ""); err != nil {
		t.Fatalf("response throttle failed: %v", err)
	}
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatalf("failed to read throttled response body: %v", err)
	}

	result := trace.Snapshot()
	if result.Throttle == nil {
		t.Fatal("expected throttle execution result")
	}
	if !result.Throttle.RequestApplied || !result.Throttle.ResponseApplied {
		t.Fatalf("expected upload and download shaping to be recorded, got %+v", result.Throttle)
	}
	if result.Throttle.UploadBytes != 1024 {
		t.Fatalf("expected upload byte count, got %d", result.Throttle.UploadBytes)
	}
	if result.Throttle.DownloadBytes != int64(len(responseBody)) {
		t.Fatalf("expected download byte count, got %d", result.Throttle.DownloadBytes)
	}
	if result.DNSOverride == nil || !result.DNSOverride.Applied {
		t.Fatalf("expected DNS override result, got %+v", result.DNSOverride)
	}
}

func TestTrafficPolicyEngineRejectsInvalidDNSOverrideIP(t *testing.T) {
	engine := NewTrafficPolicyEngine()
	if err := engine.SetDNSOverrides(`{"api.example.test":"127.0.0.2"}`); err != nil {
		t.Fatalf("failed to set valid DNS override: %v", err)
	}

	if err := engine.SetDNSOverrides(`{"api.example.test":"not-an-ip"}`); err == nil {
		t.Fatal("expected invalid DNS override IP to fail")
	}

	if got := engine.LookupDNSOverride("api.example.test"); got != "127.0.0.2" {
		t.Fatalf("expected previous DNS override to remain active, got %q", got)
	}
}

func TestTrafficPolicyEngineSanitizesThrottleConfig(t *testing.T) {
	engine := NewTrafficPolicyEngine()
	if err := engine.SetThrottleConfig(`{"enabled":true,"uploadKbps":-1,"downloadKbps":-2,"latencyMs":-3,"jitterMs":-4,"packetLoss":150}`); err != nil {
		t.Fatalf("failed to set throttle config: %v", err)
	}

	config := engine.CurrentThrottleConfig()
	if config.UploadKbps != 0 ||
		config.DownloadKbps != 0 ||
		config.LatencyMs != 0 ||
		config.JitterMs != 0 ||
		config.PacketLoss != 100 {
		t.Fatalf("expected sanitized throttle config, got %+v", config)
	}
}

func TestTrafficPolicyEngineThrottleHonorsCanceledContext(t *testing.T) {
	engine := NewTrafficPolicyEngine()
	trace := newTrafficPolicyTrace()
	if err := engine.SetThrottleConfig(`{"enabled":true,"latencyMs":1000}`); err != nil {
		t.Fatalf("failed to set throttle config: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	startedAt := time.Now()
	err := engine.ApplyRequestThrottleWithContext(ctx, 128, trace, "")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected canceled context, got %v", err)
	}
	if elapsed := time.Since(startedAt); elapsed > 100*time.Millisecond {
		t.Fatalf("expected throttle cancellation without full delay, elapsed %s", elapsed)
	}

	result := trace.Snapshot()
	if len(result.Failures) == 0 {
		t.Fatal("expected throttle interruption to be recorded")
	}
}

func TestTrafficPolicyEngineLargeResponseUsesStreamingThrottle(t *testing.T) {
	engine := NewTrafficPolicyEngine()
	trace := newTrafficPolicyTrace()
	if err := engine.SetThrottleConfig(`{"enabled":true,"name":"Large","downloadKbps":1000000}`); err != nil {
		t.Fatalf("failed to set throttle config: %v", err)
	}

	payload := bytes.Repeat([]byte("a"), 2*1024*1024)
	resp := &http.Response{
		Header:        http.Header{"Content-Type": []string{"application/octet-stream"}},
		Body:          io.NopCloser(bytes.NewReader(payload)),
		ContentLength: int64(len(payload)),
	}

	if err := engine.ApplyResponseThrottle(resp, trace, ""); err != nil {
		t.Fatalf("response throttle failed: %v", err)
	}
	if _, ok := resp.Body.(*throttledReadCloser); !ok {
		t.Fatalf("expected streaming throttle wrapper, got %T", resp.Body)
	}
	if resp.ContentLength != int64(len(payload)) {
		t.Fatalf("expected content length to be preserved, got %d", resp.ContentLength)
	}
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatalf("failed to stream throttled payload: %v", err)
	}

	result := trace.Snapshot()
	if result.Throttle == nil || result.Throttle.DownloadBytes != int64(len(payload)) {
		t.Fatalf("expected large download byte count, got %+v", result.Throttle)
	}
}

func TestTrafficPolicyEngineHTTP2ResponseCompatibility(t *testing.T) {
	engine := NewTrafficPolicyEngine()
	trace := newTrafficPolicyTrace()
	if err := engine.SetThrottleConfig(`{"enabled":true,"name":"HTTP2","downloadKbps":1000000}`); err != nil {
		t.Fatalf("failed to set throttle config: %v", err)
	}

	payload := []byte("http2 payload")
	resp := &http.Response{
		Proto:         "HTTP/2.0",
		Header:        http.Header{"Content-Type": []string{"text/plain"}},
		Body:          io.NopCloser(bytes.NewReader(payload)),
		ContentLength: int64(len(payload)),
	}

	if err := engine.ApplyResponseThrottle(resp, trace, ""); err != nil {
		t.Fatalf("HTTP/2 response throttle failed: %v", err)
	}
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("failed to read HTTP/2 response body: %v", err)
	}
	if string(got) != string(payload) {
		t.Fatalf("expected HTTP/2 payload %q, got %q", string(payload), string(got))
	}
	if resp.Proto != "HTTP/2.0" {
		t.Fatalf("expected protocol to be preserved, got %q", resp.Proto)
	}
}

func TestTrafficPolicyEngineSSEResponseCompatibility(t *testing.T) {
	engine := NewTrafficPolicyEngine()
	trace := newTrafficPolicyTrace()
	if err := engine.SetThrottleConfig(`{"enabled":true,"name":"SSE","downloadKbps":1000000}`); err != nil {
		t.Fatalf("failed to set throttle config: %v", err)
	}

	resp := &http.Response{
		Header:        http.Header{"Content-Type": []string{"text/event-stream"}},
		Body:          io.NopCloser(strings.NewReader("event: message\ndata: hello\n\n")),
		ContentLength: -1,
	}
	if err := engine.ApplyResponseThrottle(resp, trace, ""); err != nil {
		t.Fatalf("SSE response throttle failed: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("failed to read SSE body: %v", err)
	}
	if !strings.Contains(string(body), "data: hello") {
		t.Fatalf("expected SSE payload to pass through, got %q", string(body))
	}

	result := trace.Snapshot()
	if result.Throttle == nil || !result.Throttle.Streamed {
		t.Fatalf("expected streamed throttle result, got %+v", result.Throttle)
	}
}

func TestParseSSEEventsPreservesWhitespaceAndLongLines(t *testing.T) {
	longData := strings.Repeat("x", 70*1024)
	events := parseSSEEvents([]byte("event: token\ndata:  leading and trailing  \ndata:" + longData + "\n\n"))
	if len(events) != 1 {
		t.Fatalf("expected one SSE event, got %d", len(events))
	}
	if events[0].event != "token" {
		t.Fatalf("expected event name to be preserved, got %q", events[0].event)
	}
	expectedData := " leading and trailing  \n" + longData
	if events[0].data != expectedData {
		t.Fatalf("expected SSE data to preserve whitespace and long line")
	}
}

func TestStreamingSSEObservationPreservesRawEvent(t *testing.T) {
	event := parseSSEEvents([]byte(": keepalive\nid: 7\ndata: hello\nx-custom: keep\n\n"))
	if len(event) != 1 {
		t.Fatalf("expected one SSE event, got %d", len(event))
	}

	rendered, err := processStreamingSSEEvent(0, event[0], nil)
	if err != nil {
		t.Fatalf("failed to process SSE event: %v", err)
	}
	if string(rendered) != ": keepalive\nid: 7\ndata: hello\nx-custom: keep\n\n" {
		t.Fatalf("expected raw SSE event to be preserved, got %q", string(rendered))
	}
}

func TestGRPCWebTextBodyIsDecodedBeforeMessageParsing(t *testing.T) {
	payload := []byte("proto")
	frame := make([]byte, 5+len(payload))
	frame[0] = 0
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(payload)))
	copy(frame[5:], payload)

	header := http.Header{"Content-Type": []string{"application/grpc-web-text"}}
	decoded := normalizeGRPCMessageBody(header, []byte(base64.StdEncoding.EncodeToString(frame)))
	if !bytes.Equal(decoded, frame) {
		t.Fatalf("expected decoded gRPC-Web text frame, got %v", decoded)
	}
}

func TestWebSocketFrameRejectsFragmentedControlFrame(t *testing.T) {
	rawFrame := []byte{0x09, 0x00}
	if _, err := readWebSocketFrame(bytes.NewReader(rawFrame)); err == nil {
		t.Fatal("expected fragmented control frame to be rejected")
	}
}

func TestWebSocketFrameRejectsIncompleteClosePayload(t *testing.T) {
	rawFrame := []byte{0x88, 0x01, 0x03}
	if _, err := readWebSocketFrame(bytes.NewReader(rawFrame)); err == nil {
		t.Fatal("expected one-byte close payload to be rejected")
	}
}

func TestWebSocketFramePolicyRejectsUnexpectedMasking(t *testing.T) {
	state := &webSocketFramePolicyState{}
	if err := state.validateAndRecordFrame(
		webSocketDirectionClientToServer,
		webSocketFrame{fin: true, opcode: 0x1, masked: false},
	); err == nil {
		t.Fatal("expected unmasked client frame to be rejected")
	}

	state = &webSocketFramePolicyState{}
	if err := state.validateAndRecordFrame(
		webSocketDirectionServerToClient,
		webSocketFrame{fin: true, opcode: 0x1, masked: true},
	); err == nil {
		t.Fatal("expected masked server frame to be rejected")
	}
}

func TestWebSocketFramePolicyRejectsInvalidFragmentSequence(t *testing.T) {
	state := &webSocketFramePolicyState{}
	if err := state.validateAndRecordFrame(
		webSocketDirectionClientToServer,
		webSocketFrame{fin: true, opcode: 0x0, masked: true},
	); err == nil {
		t.Fatal("expected continuation without fragmented message to be rejected")
	}

	state = &webSocketFramePolicyState{}
	if err := state.validateAndRecordFrame(
		webSocketDirectionClientToServer,
		webSocketFrame{fin: false, opcode: 0x1, masked: true},
	); err != nil {
		t.Fatalf("expected fragmented text start to be accepted: %v", err)
	}
	if err := state.validateAndRecordFrame(
		webSocketDirectionClientToServer,
		webSocketFrame{fin: true, opcode: 0x2, masked: true},
	); err == nil {
		t.Fatal("expected new data frame during fragmentation to be rejected")
	}
	if err := state.validateAndRecordFrame(
		webSocketDirectionClientToServer,
		webSocketFrame{fin: true, opcode: 0x0, masked: true},
	); err != nil {
		t.Fatalf("expected final continuation to be accepted: %v", err)
	}
}

func TestClientCertificateWildcardMatchesSingleLabelOnly(t *testing.T) {
	if !matchesClientCertificateHost("*.example.test", "api.example.test") {
		t.Fatal("expected wildcard certificate rule to match one subdomain label")
	}
	if matchesClientCertificateHost("*.example.test", "deep.api.example.test") {
		t.Fatal("expected wildcard certificate rule not to match multiple labels")
	}
}

func TestReverseProxyRuleClearsStaleRawPath(t *testing.T) {
	if err := SetReverseProxyRules(`[{"enabled":true,"matchHost":"api.example.test","targetUrl":"https://edge.example.test/proxy"}]`); err != nil {
		t.Fatalf("failed to set reverse proxy rules: %v", err)
	}
	defer func() {
		if err := SetReverseProxyRules(""); err != nil {
			t.Fatalf("failed to clear reverse proxy rules: %v", err)
		}
	}()

	req := &http.Request{
		URL: &url.URL{
			Scheme:  "https",
			Host:    "api.example.test",
			Path:    "/v1/search value",
			RawPath: "/v1/search%20value",
		},
		Header: make(http.Header),
	}
	rewritten := applyReverseProxyRule(req)
	if rewritten.URL.RawPath != "" {
		t.Fatalf("expected stale raw path to be cleared, got %q", rewritten.URL.RawPath)
	}
	if got := rewritten.URL.EscapedPath(); got != "/proxy/v1/search%20value" {
		t.Fatalf("expected rewritten escaped path, got %q", got)
	}
}

func TestTrafficPolicyMetadataHeaderRoundTrip(t *testing.T) {
	engine := NewTrafficPolicyEngine()
	trace := newTrafficPolicyTrace()
	if err := engine.SetThrottleConfig(`{"enabled":true,"name":"Metadata","uploadKbps":1000000,"downloadKbps":1000000}`); err != nil {
		t.Fatalf("failed to set throttle config: %v", err)
	}
	if err := engine.SetDNSOverrides(`{"metadata.example.test":"127.0.0.3"}`); err != nil {
		t.Fatalf("failed to set DNS overrides: %v", err)
	}

	_ = engine.ResolveDialAddress("metadata.example.test:443", trace)
	if err := engine.ApplyRequestThrottle(64, trace, ""); err != nil {
		t.Fatalf("request throttle failed: %v", err)
	}

	header := http.Header{}
	setResponseTrafficPolicyHeader(header, trace)
	result := popTrafficPolicyHeader(header)
	if result == nil {
		t.Fatal("expected traffic policy metadata")
	}
	if result.Throttle == nil || result.Throttle.ProfileName != "Metadata" {
		t.Fatalf("expected throttle metadata, got %+v", result.Throttle)
	}
	if result.DNSOverride == nil || result.DNSOverride.OverrideIP != "127.0.0.3" {
		t.Fatalf("expected DNS metadata, got %+v", result.DNSOverride)
	}
	if header.Get(forcesniffTrafficPolicyHeader) != "" {
		t.Fatal("expected traffic policy metadata header to be removed after pop")
	}
}

func TestTrafficPolicyEngineEmptyOnlyHostsThrottlesArbitraryHost(t *testing.T) {
	engine := NewTrafficPolicyEngine()
	if err := engine.SetThrottleConfig(`{"enabled":true,"latencyMs":0,"jitterMs":0}`); err != nil {
		t.Fatalf("failed to set throttle config: %v", err)
	}
	if hosts := engine.CurrentThrottleConfig().OnlyHosts; len(hosts) != 0 {
		t.Fatalf("expected empty onlyHosts, got %+v", hosts)
	}

	trace := newTrafficPolicyTrace()
	if err := engine.ApplyRequestThrottle(32, trace, "arbitrary.host.test"); err != nil {
		t.Fatalf("request throttle failed: %v", err)
	}
	result := trace.Snapshot()
	if result.Throttle == nil || !result.Throttle.RequestApplied {
		t.Fatalf("expected arbitrary host to be throttled, got %+v", result.Throttle)
	}
}

func TestTrafficPolicyEngineOnlyHostsScopesRequestResponseAndWebSocket(t *testing.T) {
	engine := NewTrafficPolicyEngine()
	if err := engine.SetThrottleConfig(`{"enabled":true,"latencyMs":0,"jitterMs":0,"onlyHosts":["API.example.com","api.example.com","*.Internal.Test"]}`); err != nil {
		t.Fatalf("failed to set throttle config: %v", err)
	}
	hosts := engine.CurrentThrottleConfig().OnlyHosts
	if len(hosts) != 2 || hosts[0] != "api.example.com" || hosts[1] != "*.internal.test" {
		t.Fatalf("expected normalized onlyHosts, got %+v", hosts)
	}

	assertRequest := func(host string, want bool) {
		t.Helper()
		trace := newTrafficPolicyTrace()
		if err := engine.ApplyRequestThrottle(24, trace, host); err != nil {
			t.Fatalf("request throttle for %s: %v", host, err)
		}
		applied := trace.Snapshot().Throttle != nil && trace.Snapshot().Throttle.RequestApplied
		if applied != want {
			t.Fatalf("host %s request applied=%v, want %v", host, applied, want)
		}
	}
	assertRequest("api.example.com", true)
	assertRequest("API.EXAMPLE.COM:443", true)
	assertRequest("a.internal.test", true)
	assertRequest("a.b.internal.test", true)
	assertRequest("internal.test", false)
	assertRequest("notinternal.test", false)
	assertRequest("other.example.net", false)

	assertResponse := func(host string, want bool) {
		t.Helper()
		trace := newTrafficPolicyTrace()
		body := io.NopCloser(strings.NewReader("ok"))
		resp := &http.Response{
			Header:        http.Header{"Content-Type": []string{"text/plain"}},
			Body:          body,
			ContentLength: 2,
		}
		if err := engine.ApplyResponseThrottle(resp, trace, host); err != nil {
			t.Fatalf("response throttle for %s: %v", host, err)
		}
		applied := trace.Snapshot().Throttle != nil && trace.Snapshot().Throttle.ResponseApplied
		if applied != want {
			t.Fatalf("host %s response applied=%v, want %v", host, applied, want)
		}
		if !want && resp.Body != body {
			t.Fatal("unmatched response host replaced the body")
		}
	}
	assertResponse("api.example.com", true)
	assertResponse("service.internal.test", true)
	assertResponse("other.example.net", false)

	if err := engine.SetThrottleConfig(`{"enabled":true,"latencyMs":40,"jitterMs":0,"onlyHosts":["api.example.com","*.internal.test"]}`); err != nil {
		t.Fatalf("failed to set latency throttle config: %v", err)
	}

	assertTimed := func(name string, applied bool, run func() error) {
		t.Helper()
		started := time.Now()
		if err := run(); err != nil {
			t.Fatalf("%s failed: %v", name, err)
		}
		elapsed := time.Since(started)
		if applied {
			if elapsed < 25*time.Millisecond {
				t.Fatalf("%s expected about 40ms latency, elapsed %s", name, elapsed)
			}
			return
		}
		if elapsed >= 25*time.Millisecond {
			t.Fatalf("%s unmatched host slept, elapsed %s", name, elapsed)
		}
	}

	assertTimed("request hit", true, func() error {
		trace := newTrafficPolicyTrace()
		if err := engine.ApplyRequestThrottle(8, trace, "api.example.com"); err != nil {
			return err
		}
		if trace.Snapshot().Throttle == nil || !trace.Snapshot().Throttle.RequestApplied {
			t.Fatal("expected request throttle flag on matched host")
		}
		return nil
	})
	assertTimed("request miss", false, func() error {
		trace := newTrafficPolicyTrace()
		if err := engine.ApplyRequestThrottle(8, trace, "other.example.net"); err != nil {
			return err
		}
		if trace.Snapshot().Throttle != nil {
			t.Fatalf("expected no request throttle on miss, got %+v", trace.Snapshot().Throttle)
		}
		return nil
	})
	assertTimed("response hit", true, func() error {
		trace := newTrafficPolicyTrace()
		resp := &http.Response{
			Header:        http.Header{"Content-Type": []string{"text/plain"}},
			Body:          io.NopCloser(strings.NewReader("ok")),
			ContentLength: 2,
		}
		if err := engine.ApplyResponseThrottle(resp, trace, "a.b.internal.test"); err != nil {
			return err
		}
		if trace.Snapshot().Throttle == nil || !trace.Snapshot().Throttle.ResponseApplied {
			t.Fatal("expected response throttle flag on matched host")
		}
		return nil
	})
	assertTimed("response miss", false, func() error {
		trace := newTrafficPolicyTrace()
		body := io.NopCloser(strings.NewReader("ok"))
		resp := &http.Response{
			Header:        http.Header{"Content-Type": []string{"text/plain"}},
			Body:          body,
			ContentLength: 2,
		}
		if err := engine.ApplyResponseThrottle(resp, trace, "internal.test"); err != nil {
			return err
		}
		if trace.Snapshot().Throttle != nil {
			t.Fatalf("expected no response throttle on apex, got %+v", trace.Snapshot().Throttle)
		}
		if resp.Body != body {
			t.Fatal("apex response host replaced the body")
		}
		return nil
	})
	assertTimed("websocket hit", true, func() error {
		return engine.ApplyWebSocketThrottle(webSocketDirectionClientToServer, 16, "edge.internal.test")
	})
	assertTimed("websocket miss", false, func() error {
		return engine.ApplyWebSocketThrottle(webSocketDirectionServerToClient, 16, "notinternal.test")
	})
}

func TestTrafficPolicyEngineDNSOverridePrefersExactThenLongestSuffix(t *testing.T) {
	engine := NewTrafficPolicyEngine()
	overrides := `{
		"*.Example.COM": "127.0.0.3",
		"*.Staging.Example.COM": "127.0.0.1",
		"Auth.Staging.Example.COM": "127.0.0.2"
	}`
	if err := engine.SetDNSOverrides(overrides); err != nil {
		t.Fatalf("failed to set DNS overrides: %v", err)
	}

	cases := []struct {
		host string
		ip   string
	}{
		{host: "order.staging.example.com", ip: "127.0.0.1"},
		{host: "Order.Staging.Example.COM:443", ip: "127.0.0.1"},
		{host: "a.b.staging.example.com", ip: "127.0.0.1"},
		{host: "auth.staging.example.com", ip: "127.0.0.2"},
		{host: "AUTH.Staging.Example.com.:8443", ip: "127.0.0.2"},
		{host: "staging.example.com", ip: "127.0.0.3"},
		{host: "www.example.com", ip: "127.0.0.3"},
		{host: "a.b.example.com", ip: "127.0.0.3"},
		{host: "example.com", ip: ""},
		{host: "notexample.com", ip: ""},
	}
	for _, tc := range cases {
		if got := engine.LookupDNSOverride(tc.host); got != tc.ip {
			t.Fatalf("LookupDNSOverride(%q)=%q, want %q", tc.host, got, tc.ip)
		}
	}

	resolved := engine.ResolveDialAddress("order.staging.example.com:443", nil)
	if resolved.ResolvedAddress != "127.0.0.1:443" || resolved.ServerName != "order.staging.example.com" {
		t.Fatalf("expected wildcard dial override, got %+v", resolved)
	}
}

func TestTrafficPolicyEngineRejectsIllegalHostPattern(t *testing.T) {
	engine := NewTrafficPolicyEngine()
	if err := engine.SetThrottleConfig(`{"enabled":true,"name":"Keep","onlyHosts":["api.example.com"]}`); err != nil {
		t.Fatalf("failed to set throttle config: %v", err)
	}
	if err := engine.SetDNSOverrides(`{"api.example.test":"127.0.0.2"}`); err != nil {
		t.Fatalf("failed to set DNS overrides: %v", err)
	}

	illegal := []string{
		`{"enabled":true,"name":"Bad","onlyHosts":["api.*.example.com"]}`,
		`{"enabled":true,"name":"Bad","onlyHosts":["*"]}`,
		`{"enabled":true,"name":"Bad","onlyHosts":["*."]}`,
	}
	for _, config := range illegal {
		if err := engine.SetThrottleConfig(config); err == nil {
			t.Fatalf("expected illegal throttle pattern to fail: %s", config)
		}
		current := engine.CurrentThrottleConfig()
		if current.Name != "Keep" || len(current.OnlyHosts) != 1 || current.OnlyHosts[0] != "api.example.com" {
			t.Fatalf("illegal throttle update replaced config: %+v", current)
		}
	}

	dnsIllegal := []string{
		`{"api.*.example.com":"127.0.0.9"}`,
		`{"*":"127.0.0.9"}`,
		`{"*.":"127.0.0.9"}`,
	}
	for _, overrides := range dnsIllegal {
		if err := engine.SetDNSOverrides(overrides); err == nil {
			t.Fatalf("expected illegal DNS pattern to fail: %s", overrides)
		}
		if got := engine.LookupDNSOverride("api.example.test"); got != "127.0.0.2" {
			t.Fatalf("illegal DNS update replaced overrides, got %q", got)
		}
	}

	if err := engine.SetDNSOverrides(`{"":"127.0.0.9"," ": "127.0.0.8"}`); err != nil {
		t.Fatalf("empty DNS host should be skipped: %v", err)
	}
	if got := engine.LookupDNSOverride("api.example.test"); got != "" {
		t.Fatalf("expected empty hosts to clear overrides, got %q", got)
	}
}
