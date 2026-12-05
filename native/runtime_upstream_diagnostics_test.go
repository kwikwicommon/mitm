package mitm

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"syscall"
	"testing"

	mitmproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func TestUpstreamDiagnosticClassification(t *testing.T) {
	cases := []struct {
		name  string
		error error
		stage string
		code  string
	}{
		{"DNS", &net.DNSError{Err: "synthetic", Name: "fixture.test"}, "dns", "dns_resolution"},
		{"DNS timeout", &net.DNSError{Err: "synthetic", IsTimeout: true}, "dns", "timeout"},
		{"TCP", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}, "tcp", "connection_refused"},
		{"certificate", x509.UnknownAuthorityError{}, "tls", "certificate_validation"},
		{"generic handshake", errors.New("remote error: tls: handshake failure"), "tls", "tls_handshake"},
		{"unknown timeout stage", context.DeadlineExceeded, "unknown", "timeout"},
	}

	for _, entry := range cases {
		t.Run(entry.name, func(t *testing.T) {
			failure := classifyUpstreamFailure(entry.error)
			if failure.Stage != entry.stage || failure.Code != entry.code || failure.Direction != "upstream" {
				t.Fatalf("got %+v", failure)
			}
		})
	}
}

func TestGatewayPublishesNormalizedFailureAndKeepsPrivateHeaderOutOfCapture(t *testing.T) {
	gateway := &runtimeGateway{
		server: &http.Server{},
		httpTransport: &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return nil, &net.DNSError{Err: "synthetic resolution failure", Name: "fixture.test"}
			},
		},
	}
	req := httptest.NewRequest(http.MethodGet, "http://fixture.test/test", nil)
	req.Header.Set(forcesniffRequestIDHeader, "3")
	out := httptest.NewRecorder()
	gateway.serveHTTP(out, req)
	response := &mitmproxy.Response{StatusCode: out.Code, Header: out.Header()}
	if response.StatusCode != 502 {
		t.Fatalf("expected gateway response, got %d", response.StatusCode)
	}
	failure := takeUpstreamFailure(response, 3)
	if failure == nil || failure.Stage != "dns" || failure.Code != "dns_resolution" {
		t.Fatalf("unexpected diagnostic metadata: %+v", failure)
	}
	if response.Header.Get(forcesniffUpstreamFailureHeader) != "" {
		t.Fatal("private failure proof survived response capture")
	}
}

func TestUpstreamFailureRejectsAnUnsignedOrWrongRequestMarker(t *testing.T) {
	for _, mismatched := range []bool{false, true} {
		response := &mitmproxy.Response{
			StatusCode: http.StatusBadGateway,
			Header:     make(http.Header),
			Trailer:    make(http.Header),
		}
		if mismatched {
			setUpstreamFailureHeader(response.Header, 4, &net.DNSError{Err: "fixture"})
		} else {
			response.Header.Set(forcesniffUpstreamFailureHeader, "dns:dns_resolution.invalid")
		}
		response.Trailer.Set(forcesniffUpstreamFailureHeader, "fixture")
		if failure := takeUpstreamFailure(response, 3); failure != nil {
			t.Fatalf("accepted untrusted diagnosis: %+v", failure)
		}
		if len(response.Header) != 0 || len(response.Trailer) != 0 {
			t.Fatal("private diagnosis headers survived capture")
		}
	}
}
