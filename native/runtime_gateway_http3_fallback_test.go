package mitm

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func TestGatewayDoesNotRepeatPOSTAfterQUICDelivery(t *testing.T) {
	preserveHTTP3Policy(t)
	applyCaptureModeJSON(`{"http3DowngradeDomains":[]}`)
	var tcpRequests, quicRequests atomic.Int32
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tcpRequests.Add(1)
		_, _ = io.WriteString(w, "duplicate")
	}))
	defer origin.Close()
	packet, err := net.ListenPacket("udp4", origin.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	type connectionKey struct{}
	server := &http3.Server{
		TLSConfig: &tls.Config{Certificates: origin.TLS.Certificates},
		ConnContext: func(ctx context.Context, conn *quic.Conn) context.Context {
			return context.WithValue(ctx, connectionKey{}, conn)
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil || string(body) != "create once" {
				t.Errorf("POST body = %q, error = %v", body, err)
			}
			quicRequests.Add(1)
			_ = r.Context().Value(connectionKey{}).(*quic.Conn).CloseWithError(42, "response lost after delivery")
		}),
	}
	defer server.Close()
	go server.Serve(packet)
	pool := x509.NewCertPool()
	pool.AddCert(origin.Certificate())
	tcpTransport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
	defer tcpTransport.CloseIdleConnections()
	quicTransport := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
	defer quicTransport.Close()
	gateway := runtimeGateway{server: &http.Server{}, httpTransport: tcpTransport, http3Transport: quicTransport}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, "POST", origin.URL, strings.NewReader("create once"))
	if err != nil {
		t.Fatal(err)
	}
	response, _, _, _, err := gateway.roundTrip(request, newTrafficPolicyTrace())
	if response != nil {
		_ = response.Body.Close()
	}
	if err == nil || quicRequests.Load() != 1 || tcpRequests.Load() != 0 {
		t.Fatalf("error = %v, QUIC requests = %d, TCP requests = %d", err, quicRequests.Load(), tcpRequests.Load())
	}
}

func TestGatewayCanFallbackBeforeQUICConnectionExists(t *testing.T) {
	preserveHTTP3Policy(t)
	applyCaptureModeJSON(`{"http3DowngradeDomains":[]}`)
	var tcpRequests atomic.Int32
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != "create once" {
			t.Errorf("POST body = %q, error = %v", body, err)
		}
		tcpRequests.Add(1)
		_, _ = io.WriteString(w, "delivered")
	}))
	defer origin.Close()
	pool := x509.NewCertPool()
	pool.AddCert(origin.Certificate())
	tcpTransport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
	defer tcpTransport.CloseIdleConnections()
	quicTransport := &http3.Transport{Dial: func(context.Context, string, *tls.Config, *quic.Config) (*quic.Conn, error) {
		return nil, errors.New("QUIC connection unavailable")
	}}
	defer quicTransport.Close()
	gateway := runtimeGateway{server: &http.Server{}, httpTransport: tcpTransport, http3Transport: quicTransport}
	request, err := http.NewRequest("POST", origin.URL, strings.NewReader("create once"))
	if err != nil {
		t.Fatal(err)
	}
	response, protocol, _, _, err := gateway.roundTrip(request, newTrafficPolicyTrace())
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || string(body) != "delivered" || protocol == "HTTP/3" || tcpRequests.Load() != 1 {
		t.Fatalf("body = %q, error = %v, protocol = %s, requests = %d", body, err, protocol, tcpRequests.Load())
	}
}
