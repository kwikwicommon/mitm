package main

import (
	"context"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestUpstreamLoopGuardRejectsGatewayAfterDNSResolution(t *testing.T) {
	gateway := &runtimeGateway{}
	address, err := gateway.start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gateway.stop)
	parsed, _ := url.Parse(address)
	for _, host := range []string{"127.0.0.1", "localhost"} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		conn, err := gateway.dialGuardedTCP(ctx, "tcp4", net.JoinHostPort(host, parsed.Port()))
		cancel()
		if conn != nil {
			_ = conn.Close()
			t.Fatal("self-referencing connection was returned")
		}
		if err == nil || !strings.Contains(err.Error(), "capture proxy listener") {
			t.Fatalf("host %s: expected loop rejection, got %v", host, err)
		}
	}
}

func TestUpstreamLoopGuardAllowsAnotherLocalPort(t *testing.T) {
	gateway := &runtimeGateway{}
	if _, err := gateway.start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gateway.stop)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := gateway.dialGuardedTCP(ctx, "tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
}

func TestUpstreamLoopGuardMatchesActualCaptureBinding(t *testing.T) {
	captureModes.mu.Lock()
	originalPort := captureModes.port
	captureModes.port = 8880
	captureModes.mu.Unlock()
	originalPolicy := currentListenPolicy()
	t.Cleanup(func() {
		captureModes.mu.Lock()
		captureModes.port = originalPort
		captureModes.mu.Unlock()
		listenPolicyMu.Lock()
		listenPolicy = originalPolicy
		listenPolicyMu.Unlock()
	})
	gateway := &runtimeGateway{}
	for _, host := range []string{"127.0.0.1", "::1", "0.0.0.0", "::"} {
		listenPolicyMu.Lock()
		listenPolicy = proxyListenPolicy{AllowLan: true, BindHost: host, AllowedClients: []string{"192.0.2.2"}, ExpiresAt: time.Now().Add(time.Hour).Format(time.RFC3339)}
		listenPolicyMu.Unlock()
		ip := host
		if host == "0.0.0.0" {
			ip = "127.0.0.1"
		} else if host == "::" {
			ip = "::1"
		}
		if !gateway.isProxyListenerAddress(&net.TCPAddr{IP: net.ParseIP(ip), Port: 8880}) {
			t.Fatalf("did not reject active bind %s", host)
		}
		if gateway.isProxyListenerAddress(&net.TCPAddr{IP: net.ParseIP(ip), Port: 8881}) {
			t.Fatalf("rejected unrelated port for %s", host)
		}
		if gateway.isProxyListenerAddress(&net.TCPAddr{IP: net.ParseIP("192.0.2.99"), Port: 8880}) {
			t.Fatalf("rejected remote proxy for %s", host)
		}
	}
}

func TestCanonicalUpstreamPorts(t *testing.T) {
	for raw, want := range map[string]string{
		"http://proxy.test":              "proxy.test:80",
		"https://proxy.test":             "proxy.test:443",
		"socks5://proxy.test":            "proxy.test:1080",
		"socks5h://[::1]":                "[::1]:1080",
		"https://user:secret@[::1]:9443": "[::1]:9443",
	} {
		parsed, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if actual := canonicalProxyAddress(parsed); actual != want {
			t.Fatalf("%s: got %s, want %s", parsed.Redacted(), actual, want)
		}
	}
}
