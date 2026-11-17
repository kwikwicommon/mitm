package main

import (
	"net/http"
	"net/url"
	"testing"
)

func TestUpstreamBypassLocalhostAndLoopback(t *testing.T) {
	t.Cleanup(resetUpstreamProxyForTest)
	if err := SetUpstreamProxyBypass(`["*.corp.internal"]`); err != nil {
		t.Fatal(err)
	}
	SetUpstreamProxy("http://proxy.example:8080")
	gateway := &runtimeGateway{}

	for _, host := range []string{
		"localhost",
		"LOCALHOST",
		"localhost:443",
		"127.0.0.1",
		"127.0.0.1:8443",
		"[::1]",
		"[::1]:443",
		"foo.localhost",
		"FOO.LOCALHOST:9",
	} {
		got, err := gateway.resolveExternalUpstreamProxy(requestForHost(host))
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		if got != nil {
			t.Fatalf("%s returned proxy %s", host, got)
		}
	}
}

func TestUpstreamBypassWildcardLocal(t *testing.T) {
	t.Cleanup(resetUpstreamProxyForTest)
	if err := SetUpstreamProxyBypass(`[" *.LOCAL ", "", "*.example.com"]`); err != nil {
		t.Fatal(err)
	}
	SetUpstreamProxy("http://proxy.example:8080")
	gateway := &runtimeGateway{}

	for _, host := range []string{"local", "foo.local", "FOO.LOCAL:443", "example.com", "api.example.com"} {
		got, err := gateway.resolveExternalUpstreamProxy(requestForHost(host))
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		if got != nil {
			t.Fatalf("%s returned proxy %s", host, got)
		}
	}

	SetUpstreamProxy("http://proxy.example:8080")
	if err := SetUpstreamProxyBypass(`["*"]`); err != nil {
		t.Fatal(err)
	}
	got, err := gateway.resolveExternalUpstreamProxy(requestForHost("anywhere.test"))
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatalf("star pattern returned %s", got)
	}
}

func TestUpstreamBypassNonMatchingHostUsesProxy(t *testing.T) {
	t.Cleanup(resetUpstreamProxyForTest)
	if err := SetUpstreamProxyBypass(`["*.local"]`); err != nil {
		t.Fatal(err)
	}
	SetUpstreamProxy("http://proxy.example:8080")
	gateway := &runtimeGateway{}

	want, err := url.Parse("http://proxy.example:8080")
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"example.com", "notlocal", "local.example"} {
		got, err := gateway.resolveExternalUpstreamProxy(requestForHost(host))
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		if got == nil || got.String() != want.String() {
			t.Fatalf("%s proxy = %v, want %s", host, got, want)
		}
	}
}

func TestUpstreamBypassEmptyUpstream(t *testing.T) {
	t.Cleanup(resetUpstreamProxyForTest)
	if err := SetUpstreamProxyBypass(`["*"]`); err != nil {
		t.Fatal(err)
	}
	SetUpstreamProxy("")
	gateway := &runtimeGateway{}

	got, err := gateway.resolveExternalUpstreamProxy(requestForHost("example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatalf("empty upstream returned %s", got)
	}
}

func TestUpstreamBypassRejectsInvalidJSON(t *testing.T) {
	t.Cleanup(resetUpstreamProxyForTest)
	if err := SetUpstreamProxyBypass(`["keep.example"]`); err != nil {
		t.Fatal(err)
	}
	if err := SetUpstreamProxyBypass(`{"not":"a list"}`); err == nil {
		t.Fatal("expected invalid JSON to fail")
	}
	SetUpstreamProxy("http://proxy.example:8080")
	gateway := &runtimeGateway{}
	got, err := gateway.resolveExternalUpstreamProxy(requestForHost("keep.example"))
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatal("previous bypass list was replaced by invalid JSON")
	}
}

func requestForHost(host string) *http.Request {
	return &http.Request{
		Method: http.MethodGet,
		Host:   host,
		URL: &url.URL{
			Scheme: "https",
			Host:   host,
			Path:   "/",
		},
	}
}

func resetUpstreamProxyForTest() {
	SetUpstreamProxy("")
	upstreamProxyBypassMutex.Lock()
	upstreamProxyBypassList = nil
	upstreamProxyBypassMutex.Unlock()
}
