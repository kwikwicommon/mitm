package mitm

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func preserveHTTP3Policy(t *testing.T) {
	t.Helper()
	captureModes.mu.Lock()
	previous := append([]string{}, captureModes.http3DowngradeDomains...)
	captureModes.mu.Unlock()
	t.Cleanup(func() {
		payload, _ := json.Marshal(map[string]any{"http3DowngradeDomains": previous})
		applyCaptureModeJSON(string(payload))
	})
}

func TestHTTP3DowngradePolicyValidatesAndFiltersDomains(t *testing.T) {
	preserveHTTP3Policy(t)
	status := applyCaptureModeJSON(`{"http3DowngradeDomains":["API.example.test.","*.stream.example.test"]}`)
	if strings.HasPrefix(status, "capture mode rejected:") {
		t.Fatal(status)
	}
	for _, host := range []string{"api.example.test:443", "nested.stream.example.test"} {
		if !http3RequiresTCP(host) {
			t.Fatalf("downgrade domain did not match %s", host)
		}
		header := http.Header{"Alt-Svc": {`h3=":443"`}, "X-Unrelated": {"kept"}}
		filterHTTP3Advertisement(host, header)
		if header.Get("Alt-Svc") != "" || header.Get("X-Unrelated") != "kept" {
			t.Fatalf("unexpected header filtering %v", header)
		}
	}
	for _, host := range []string{"stream.example.test", "other.example.test", "api.example.test.attacker.test"} {
		if http3RequiresTCP(host) {
			t.Fatalf("unmatched domain was downgraded: %s", host)
		}
	}
	for _, invalid := range []string{"https://api.example.test", "invalid host", "127.0.0.1", "a..example.test"} {
		payload, _ := json.Marshal(map[string]any{"http3DowngradeDomains": []string{invalid}})
		if !strings.HasPrefix(applyCaptureModeJSON(string(payload)), "capture mode rejected:") || !http3RequiresTCP("api.example.test") {
			t.Fatal("invalid policy replaced a valid one")
		}
	}
	request, err := http.NewRequest("GET", "https://api.example.test/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if runtimeProxyGateway.shouldUseHTTP3(request) {
		t.Fatal("TCP-only domain used upstream QUIC")
	}
	applyCaptureModeJSON(`{"http3DowngradeDomains":[]}`)
	if http3RequiresTCP("api.example.test") || !runtimeProxyGateway.shouldUseHTTP3(request) {
		t.Fatal("clearing the policy did not restore protocol negotiation")
	}
}

func TestHTTP3DowngradeRejectsNewQUICAndExistingRequests(t *testing.T) {
	preserveHTTP3Policy(t)
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)
	previous := http3Client
	t.Cleanup(func() { http3Client = previous })
	applyCaptureModeJSON(`{"http3DowngradeDomains":[]}`)
	var forwarded atomic.Int32
	http3Client = &http.Client{Transport: http3TestTransport(func(r *http.Request) (*http.Response, error) {
		forwarded.Add(1)
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("delivered"))}, nil
	})}
	packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	certificate := newTestCertificate(t)
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	server := &http3.Server{TLSConfig: newHTTP3TLSConfig(func(string) (*tls.Certificate, error) {
		return &certificate, nil
	}), Handler: http.HandlerFunc(handleHTTP3)}
	defer server.Close()
	go server.Serve(packet)
	newTransport := func() *http3.Transport {
		return &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost"},
			Dial: func(ctx context.Context, _ string, config *tls.Config, options *quic.Config) (*quic.Conn, error) {
				return quic.DialAddr(ctx, packet.LocalAddr().String(), config, options)
			}}
	}
	transport := newTransport()
	defer transport.Close()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	response, err := client.Get("https://localhost/live")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	applyCaptureModeJSON(`{"http3DowngradeDomains":["localhost"]}`)
	response, err = client.Get("https://localhost/live")
	if err != nil || response.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("existing QUIC request was not rejected: %v %v", response, err)
	}
	_ = response.Body.Close()
	denied := newTransport()
	defer denied.Close()
	if _, err := (&http.Client{Transport: denied, Timeout: time.Second}).Get("https://localhost/live"); err == nil {
		t.Fatal("new QUIC handshake was accepted for a TCP-only domain")
	}
	if forwarded.Load() != 1 {
		t.Fatal("a denied request reached the upstream transport")
	}
	applyCaptureModeJSON(`{"http3DowngradeDomains":[]}`)
	restored := newTransport()
	defer restored.Close()
	response, err = (&http.Client{Transport: restored, Timeout: time.Second}).Get("https://localhost/live")
	if err != nil || response.StatusCode != 200 || forwarded.Load() != 2 {
		t.Fatalf("disabled downgrade policy did not restore QUIC: %v %v", response, err)
	}
	_ = response.Body.Close()
}
