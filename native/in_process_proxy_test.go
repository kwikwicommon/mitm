package mitm

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestInProcessProxyUsesPublishedRulesAndIsolatedOutbound(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)
	resetPublishedPolicyForTest(t)
	var originHits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		originHits.Add(1)
		_, _ = fmt.Fprint(writer, "origin-"+request.URL.Path)
	}))
	defer origin.Close()
	evaluations := atomic.Int32{}
	_, err := PublishPolicy(`{"schemaVersion":1,"ruleAssets":{"rewriteRules":[{"enabled":true}]}}`,
		func(_ map[string]any) (map[string]any, error) {
			evaluations.Add(1)
			return map[string]any{}, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	captured := make(chan RequestData, 1)
	SetRuntimeEventSink(func(_ int64, kind, payload string) bool {
		if kind == "request_observe" {
			var request RequestData
			if json.Unmarshal([]byte(payload), &request) == nil {
				select {
				case captured <- request:
				default:
				}
			}
		}
		return true
	})
	t.Cleanup(ClearRuntimeEventSink)
	var protectedDials atomic.Int32
	tunnel, err := StartInProcessProxy(InProcessProxyOptions{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			protectedDials.Add(1)
			if strings.Contains(address, "forcesniff-") {
				return nil, fmt.Errorf("an internal address reached the outbound dialer")
			}
			return (&net.Dialer{}).DialContext(ctx, network, address)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	runtimeProxyGateway.mu.Lock()
	isMemory := runtimeProxyGateway.listener.Addr().Network() == "memory"
	runtimeProxyGateway.mu.Unlock()
	if !isMemory || tunnel.entry.Addr().Network() != "memory" || mitmProxy != nil {
		t.Fatal("standalone capture opened a socket-based capture listener")
	}

	proxyAddress, _ := url.Parse("http://ingress.fixture")
	client := &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(proxyAddress),
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return tunnel.Open(ctx)
		},
	}}
	response, err := client.Get(origin.URL + "/http")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil || string(body) != "origin-/http" || protectedDials.Load() != 1 || originHits.Load() != 1 ||
		evaluations.Load() == 0 {
		t.Fatalf("request missed the shared outbound route or evaluator: %q %v", body, err)
	}
	select {
	case request := <-captured:
		if request.SourceProvenance["captureSource"] != "mobileStandalone" {
			t.Fatal("standalone provenance was absent from the event")
		}
	case <-time.After(time.Second):
		t.Fatal("in-process HTTP was not captured")
	}
}

func TestInProcessProxyBypassesTLSWithoutAnActiveDeviceRoot(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(writer, "original certificate")
	}))
	defer origin.Close()
	dialer := &net.Dialer{}
	tunnel, err := StartInProcessProxy(InProcessProxyOptions{DialContext: dialer.DialContext})
	if err != nil {
		t.Fatal(err)
	}
	defer tunnel.Close()
	address, _ := url.Parse("http://ingress.fixture")
	transport := origin.Client().Transport.(*http.Transport).Clone()
	transport.Proxy = http.ProxyURL(address)
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return tunnel.Open(ctx)
	}
	defer transport.CloseIdleConnections()
	response, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Get(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	if response.TLS == nil || !response.TLS.PeerCertificates[0].Equal(origin.Certificate()) {
		t.Fatal("TLS passthrough selected a synthetic certificate")
	}
	assertHTTPResponse(t, response, 200, "original certificate")
}
