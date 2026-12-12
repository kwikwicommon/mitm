package mitm

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	xproxy "golang.org/x/net/proxy"
)

func TestGatewayDomainActionsForHTTPAndSOCKS(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)
	installTestCaptureRoot(t)
	t.Cleanup(func() { _ = setGatewayDomainRules("[]") })
	setRules := func(rules ...gatewayDomainRule) {
		t.Helper()
		data, err := json.Marshal(rules)
		if err != nil {
			t.Fatal(err)
		}
		if err := setGatewayDomainRules(string(data)); err != nil {
			t.Fatal(err)
		}
	}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.URL.Path)
	}))
	defer upstream.Close()
	originAddress := upstream.Listener.Addr().String()
	var connectCount atomic.Int32
	forward := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			if r.Host != originAddress {
				t.Errorf("forward proxy got unexpected CONNECT target %s", r.Host)
				http.Error(w, "unexpected target", http.StatusBadGateway)
				return
			}
			origin, err := net.DialTimeout("tcp", originAddress, 3*time.Second)
			if err != nil {
				t.Error(err)
				http.Error(w, "origin unavailable", http.StatusBadGateway)
				return
			}
			defer origin.Close()
			conn, reader, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			connectCount.Add(1)
			if _, err := reader.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
				t.Error(err)
				return
			}
			if err := reader.Flush(); err != nil {
				t.Error(err)
				return
			}
			transferBidirectional(conn, origin)
			return
		}
		if r.URL.Host != "gateway.test" {
			t.Errorf("forward proxy got %s", r.URL)
		}
		_, _ = io.WriteString(w, "via-upstream")
	}))
	defer forward.Close()
	observed := &callbackRecorder{}
	paused := make(chan callbackEvent, 4)
	SetRequestInterceptionEnabled(false)
	SetRuntimeEventSink(func(id int64, kind, payload string) bool {
		if kind == "request" || kind == "request_observe" {
			request := &RequestData{}
			if err := json.Unmarshal([]byte(payload), request); err != nil {
				t.Errorf("unmarshal request: %v", err)
			}
			event := callbackEvent{ID: id, Type: kind, Request: request}
			observed.add(event)
			if request.SourceProvenance["gatewayPause"] == true {
				paused <- event
				return true
			}
		}
		if kind == "request" || kind == "response" {
			ResumeRequest(id, `{"type":"continue"}`)
		}
		return true
	})
	port := reservePort(t)
	if err := StartProxyServer(port); err != nil {
		t.Fatal(err)
	}
	runtimeProxyGateway.mu.Lock()
	originPool := x509.NewCertPool()
	originPool.AddCert(upstream.Certificate())
	runtimeProxyGateway.httpTransport.TLSClientConfig = &tls.Config{RootCAs: originPool}
	runtimeProxyGateway.httpTransport.DialTLSContext = nil
	runtimeProxyGateway.httpTransport.DisableKeepAlives = true
	if runtimeProxyGateway.http3Transport != nil {
		_ = runtimeProxyGateway.http3Transport.Close()
		runtimeProxyGateway.http3Transport = nil
	}
	runtimeProxyGateway.mu.Unlock()
	SetRequestInterceptionEnabled(false)
	address := net.JoinHostPort("127.0.0.1", fmt.Sprint(port))
	proxyURL, _ := url.Parse("http://" + address)
	root := mitmProxy.GetCertificate()
	pool := x509.NewCertPool()
	pool.AddCert(&root)
	pool.AddCert(upstream.Certificate())
	buildTransport := func(socks bool) *http.Transport {
		transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, DisableKeepAlives: true}
		if socks {
			dialer, err := xproxy.SOCKS5("tcp", address, nil, xproxy.Direct)
			if err != nil {
				t.Fatal(err)
			}
			transport.DialContext = dialer.(xproxy.ContextDialer).DialContext
		} else {
			transport.Proxy = http.ProxyURL(proxyURL)
		}
		return transport
	}
	setRules(gatewayDomainRule{Host: "gateway.test", Action: "upstream", Upstream: forward.URL})
	client := &http.Client{Transport: buildTransport(false), Timeout: 5 * time.Second}
	response, err := client.Get("http://gateway.test/forward")
	if err != nil {
		t.Fatal(err)
	}
	assertHTTPResponse(t, response, 200, "via-upstream")

	for _, socks := range []bool{false, true} {
		client := &http.Client{Transport: buildTransport(socks), Timeout: 5 * time.Second}
		setRules(gatewayDomainRule{Host: "127.0.0.1", Action: "silent"})
		silentPath := fmt.Sprintf("/silent-%t", socks)
		response, err := client.Get(upstream.URL + silentPath)
		if err != nil {
			t.Fatal(err)
		}
		if !response.TLS.PeerCertificates[0].Equal(upstream.Certificate()) {
			t.Fatal("silent connection received a substituted certificate")
		}
		assertHTTPResponse(t, response, 200, silentPath)
		observed.mu.Lock()
		for _, event := range observed.events {
			if event.Request.URL == upstream.URL+silentPath {
				observed.mu.Unlock()
				t.Fatal("silent request was captured")
			}
		}
		observed.mu.Unlock()

		setRules(gatewayDomainRule{Host: "127.0.0.1", Action: "block"})
		if response, err := client.Get(upstream.URL + "/denied"); err == nil {
			_ = response.Body.Close()
			t.Fatal("Gateway block allowed the TLS connection")
		}

		setRules(gatewayDomainRule{Host: "127.0.0.1", Action: "allow"})
		allowedPath := fmt.Sprintf("/allowed-%t", socks)
		response, err = client.Get(upstream.URL + allowedPath)
		if err != nil {
			t.Fatal(err)
		}
		assertHTTPResponse(t, response, 200, allowedPath)
		observed.waitFor(t, "captured allowed request", func(event callbackEvent) bool {
			return event.Request.URL == upstream.URL+allowedPath
		})

		setRules(gatewayDomainRule{Host: "127.0.0.1", Action: "pause"})
		for _, action := range []struct {
			name, native string
			status       int
		}{
			{"continue", `{"type":"continue"}`, 200},
			{"abort", `{"type":"drop"}`, 403},
		} {
			result := make(chan *http.Response, 1)
			go func() {
				response, err := client.Get(upstream.URL + "/" + action.name)
				if err != nil {
					t.Error(err)
				}
				result <- response
			}()
			select {
			case event := <-paused:
				if event.Type != "request" {
					t.Fatal("Gateway did not request interception")
				}
				ResumeRequest(event.ID, action.native)
			case <-time.After(4 * time.Second):
				t.Fatal("Gateway pause not reported")
			}
			if response := <-result; response == nil || response.StatusCode != action.status {
				t.Fatalf("unexpected %s result: %v", action.name, response)
			} else {
				_ = response.Body.Close()
			}
		}

		setRules(gatewayDomainRule{Host: "127.0.0.1", Action: "upstream", Upstream: forward.URL})
		previousConnects := connectCount.Load()
		chainedPath := fmt.Sprintf("/chained-%t", socks)
		response, err = client.Get(upstream.URL + chainedPath)
		if err != nil {
			t.Fatal(err)
		}
		assertHTTPResponse(t, response, 200, chainedPath)
		if got := connectCount.Load(); got != previousConnects+1 {
			t.Fatalf("SOCKS=%v: expected one upstream CONNECT, got %d", socks, got-previousConnects)
		}
	}
}
