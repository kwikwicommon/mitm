package mitm

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func TestMobileHTTP3SourcesPreserveDeviceAndQUICIdentity(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)
	recordObservedTrafficForTest()
	preserveHTTP3Policy(t)
	previousClient := http3Client
	captureModes.mu.Lock()
	previousHTTP3 := captureModes.explicitHTTP3
	captureModes.mu.Unlock()
	t.Cleanup(func() {
		http3Client = previousClient
		captureModes.mu.Lock()
		captureModes.explicitHTTP3 = previousHTTP3
		captureModes.mu.Unlock()
	})
	if _, err := startMobileHTTP3Source("phone"); err == nil {
		t.Fatal("a device source started without the capture listener")
	}
	pool := configureMobileHTTP3TestCA(t)
	if err := StartProxyServer(reservePort(t)); err != nil {
		t.Fatal(err)
	}
	applyCaptureModeJSON(`{"http3":true,"http3DowngradeDomains":[]}`)
	http3Client = &http.Client{Transport: http3TestTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Proto: "HTTP/1.1", Header: make(http.Header), Body: io.NopCloser(strings.NewReader("mobile-response"))}, nil
	})}
	var sources []*mobileHTTP3Source
	var clients []*http.Client
	for _, device := range []string{"phone-one", "phone-two"} {
		source, err := startMobileHTTP3Source(device)
		if err != nil {
			t.Fatal(err)
		}
		sources = append(sources, source)
		transport := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: pool},
			Dial: func(ctx context.Context, _ string, config *tls.Config, options *quic.Config) (*quic.Conn, error) {
				return quic.DialAddr(ctx, source.Address, config, options)
			}}
		t.Cleanup(func() { _ = transport.Close() })
		client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
		clients = append(clients, client)
		response, err := client.Get("https://localhost/mobile")
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil || string(body) != "mobile-response" {
			t.Fatalf("body = %q, error = %v", body, err)
		}
	}
	cacheMutex.Lock()
	if len(requestCache) != 2 || len(responseCache) != 2 {
		cacheMutex.Unlock()
		t.Fatal("device requests were not captured")
	}
	for index, device := range []string{"phone-one", "phone-two"} {
		request := requestCache[index]
		if request.SourceProvenance["deviceId"] != device || request.SourceProvenance["captureSource"] != "mobileIpTunnel" ||
			request.SourceProvenance["quicConnectionId"] == nil || request.ProtocolVersion != "HTTP/3" || responseCache[index].SourceProvenance["deviceId"] != device {
			cacheMutex.Unlock()
			t.Fatalf("request and response lost QUIC or device identity: %+v", request)
		}
	}
	cacheMutex.Unlock()
	applyCaptureModeJSON(`{"http3DowngradeDomains":["localhost"]}`)
	for _, client := range clients {
		if response, err := client.Get("https://localhost/mobile"); err == nil {
			_ = response.Body.Close()
			t.Fatal("an existing mobile QUIC source ignored domain downgrade")
		}
	}
	stopHTTP3()
	mobileHTTP3Sources.Lock()
	remaining := len(mobileHTTP3Sources.sessions)
	mobileHTTP3Sources.Unlock()
	if remaining != 0 {
		t.Fatalf("%d device sources survived listener shutdown", remaining)
	}
	for _, source := range sources {
		packet, err := net.ListenPacket("udp4", source.Address)
		if err != nil {
			t.Fatalf("source port was not released: %v", err)
		}
		_ = packet.Close()
	}
}

func configureMobileHTTP3TestCA(t *testing.T) *x509.CertPool {
	t.Helper()
	root := installTestCaptureRoot(t)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return pool
}
