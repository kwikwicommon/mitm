package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestListenPolicyDefaultsToLoopback(t *testing.T) {
	previous := currentListenPolicy()
	t.Cleanup(func() {
		raw, err := json.Marshal(previous)
		if err != nil {
			t.Fatal(err)
		}
		if err := setProxyListenPolicy(string(raw)); err != nil {
			t.Fatal(err)
		}
	})

	if err := setProxyListenPolicy(""); err != nil {
		t.Fatal(err)
	}
	if got := listenAddress(8888); got != "127.0.0.1:8888" {
		t.Fatalf("default listen address = %s", got)
	}
	if clientAllowed("10.0.0.8:1234") {
		t.Fatal("LAN client allowed while LAN mode is off")
	}
	if !clientAllowed("127.0.0.1:1234") {
		t.Fatal("loopback client denied")
	}

	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	active := fmt.Sprintf(
		`{"allowLan":true,"bindHost":"0.0.0.0","allowedClients":["10.0.0.8"],"expiresAt":%q}`,
		future,
	)
	if err := setProxyListenPolicy(active); err != nil {
		t.Fatal(err)
	}
	if got := listenAddress(8888); got != "0.0.0.0:8888" {
		t.Fatalf("LAN listen address = %s", got)
	}
	if !clientAllowed("10.0.0.8:9") {
		t.Fatal("allowlisted client denied")
	}
	if clientAllowed("10.0.0.9:9") {
		t.Fatal("unlisted client allowed")
	}

	expired := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	stale := fmt.Sprintf(
		`{"allowLan":true,"bindHost":"192.168.1.2","allowedClients":["10.0.0.8"],"expiresAt":%q}`,
		expired,
	)
	if err := setProxyListenPolicy(stale); err != nil {
		t.Fatal(err)
	}
	if clientAllowed("10.0.0.8:9") {
		t.Fatal("expired LAN client allowed")
	}
	if got := listenAddress(8888); got != "127.0.0.1:8888" {
		t.Fatalf("expired listen address = %s", got)
	}
	if err := setProxyListenPolicy(`{"allowLan":true}`); err == nil {
		t.Fatal("incomplete LAN policy accepted")
	}
}

func TestProxyEntryRejectsUnauthorizedHTTPAndConnect(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)
	localIP := localLANTestIP(t)
	expiry := time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
	if err := setProxyListenPolicy(fmt.Sprintf(`{"allowLan":true,"bindHost":"0.0.0.0","allowedClients":["192.0.2.1"],"expiresAt":%q}`, expiry)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = setProxyListenPolicy("") })
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer upstream.Close()
	port := reservePort(t)
	if err := StartProxyServer(port); err != nil {
		t.Fatal(err)
	}
	for _, request := range []string{
		fmt.Sprintf("GET %s/ HTTP/1.1\r\nHost: example.test\r\n\r\n", upstream.URL),
		fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: example.test\r\n\r\n", upstream.Listener.Addr()),
	} {
		dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: localIP}, Timeout: time.Second}
		conn, err := dialer.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		_, _ = conn.Write([]byte(request))
		response, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err == nil && response.StatusCode < 400 {
			t.Errorf("unauthorized request accepted: %s", response.Status)
		}
		_ = conn.Close()
	}
	if hits.Load() != 0 {
		t.Fatal("unauthorized traffic reached upstream")
	}
}

func TestProxyPolicyClosesExistingTunnelOnRevocationAndExpiry(t *testing.T) {
	for _, mode := range []string{"revoked", "expired"} {
		t.Run(mode, func(t *testing.T) {
			resetProxyStateForTest()
			t.Cleanup(resetProxyStateForTest)
			localIP := localLANTestIP(t)
			t.Cleanup(func() { _ = setProxyListenPolicy("") })
			expiry := time.Now().Add(time.Hour)
			policy := func(end time.Time) string {
				return fmt.Sprintf(`{"allowLan":true,"bindHost":"0.0.0.0","allowedClients":[%q],"expiresAt":%q}`, localIP.String(), end.UTC().Format(time.RFC3339Nano))
			}
			if err := setProxyListenPolicy(policy(expiry)); err != nil {
				t.Fatal(err)
			}
			upstream, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer upstream.Close()
			accepted := make(chan net.Conn, 1)
			go func() {
				conn, err := upstream.Accept()
				if err == nil {
					accepted <- conn
				}
			}()
			port := reservePort(t)
			if err := StartProxyServer(port); err != nil {
				t.Fatal(err)
			}
			mitmProxy.SetShouldInterceptRule(func(*http.Request) bool { return false })
			dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: localIP}, Timeout: time.Second}
			conn, err := dialer.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			_, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", upstream.Addr(), upstream.Addr())
			if err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(conn)
			response, err := http.ReadResponse(reader, nil)
			if err != nil || response.StatusCode != 200 {
				t.Fatalf("CONNECT failed: %v %v", response, err)
			}
			// The runtime gateway waits for initial tunnel bytes before dialing.
			if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", upstream.Addr()); err != nil {
				t.Fatal(err)
			}
			var peer net.Conn
			select {
			case peer = <-accepted:
			case <-time.After(3 * time.Second):
				t.Fatal("upstream was not connected")
			}
			defer peer.Close()
			if mode == "revoked" {
				err = setProxyListenPolicy("")
			} else {
				err = setProxyListenPolicy(policy(time.Now().Add(100 * time.Millisecond)))
			}
			if err != nil {
				t.Fatal(err)
			}
			_, err = reader.ReadByte()
			if err == nil {
				t.Fatal("unauthorized tunnel still carries data")
			}
			if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
				t.Fatal("unauthorized tunnel was not closed")
			}
		})
	}
}

func localLANTestIP(t *testing.T) net.IP {
	t.Helper()
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range addresses {
		network, ok := address.(*net.IPNet)
		if ok && network.IP.To4() != nil && !network.IP.IsLoopback() {
			return network.IP.To4()
		}
	}
	t.Skip("requires a local non-loopback IPv4 interface")
	return nil
}

func TestProxyListenPolicyPreservesBindFamilyAndValidatesAddresses(t *testing.T) {
	previous := currentListenPolicy()
	t.Cleanup(func() {
		raw, err := json.Marshal(previous)
		if err != nil {
			t.Fatal(err)
		}
		if err := setProxyListenPolicy(string(raw)); err != nil {
			t.Fatal(err)
		}
	})
	expiry := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	for _, host := range []string{"0.0.0.0", "::", "192.0.2.2"} {
		raw := fmt.Sprintf(`{"allowLan":true,"bindHost":%q,"allowedClients":["2001:0db8:0000:0000:0000:0000:0000:0001"],"expiresAt":%q}`, host, expiry)
		if err := setProxyListenPolicy(raw); err != nil {
			t.Fatal(err)
		}
		if got := listenAddress(8888); got != net.JoinHostPort(host, "8888") {
			t.Fatalf("bind address = %s", got)
		}
		if !clientAllowed("[2001:db8::1]:1234") {
			t.Fatal("equivalent IPv6 address denied")
		}
	}
	for _, raw := range []string{
		fmt.Sprintf(`{"allowLan":true,"bindHost":"invalid","allowedClients":["192.0.2.1"],"expiresAt":%q}`, expiry),
		fmt.Sprintf(`{"allowLan":true,"bindHost":"0.0.0.0","allowedClients":["invalid"],"expiresAt":%q}`, expiry),
	} {
		if err := setProxyListenPolicy(raw); err == nil {
			t.Fatal("invalid address accepted")
		}
	}
}
