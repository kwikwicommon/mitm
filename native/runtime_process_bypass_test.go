package main

import (
	"errors"
	"net/http"
	"testing"
	"time"
)

var errProcessGone = errors.New("process exited")

func TestProcessBypassDefaultsToAllApps(t *testing.T) {
	setProcessPolicy(false, []string{"Safari"})
	t.Cleanup(func() {
		setProcessPolicy(false, nil)
	})
	request := &http.Request{RemoteAddr: "127.0.0.1:9"}
	if !processAllowsMitm(request) {
		t.Fatal("all-apps mode should keep MITM")
	}
}

func TestTargetedModeTunnelsProcessesOutsideAllowlist(t *testing.T) {
	resetProcessNameCache()
	previous := lookupProcessNameFn
	t.Cleanup(func() {
		lookupProcessNameFn = previous
		setProcessPolicy(false, nil)
		resetProcessNameCache()
	})
	lookupProcessNameFn = func(port int) (string, error) {
		if port != 4321 {
			t.Fatalf("lookup port = %d", port)
		}
		return "/Applications/curl", nil
	}
	request := &http.Request{RemoteAddr: "10.0.0.8:4321"}
	setProcessPolicy(true, []string{"Safari"})
	if processAllowsMitm(request) {
		t.Fatal("curl should be tunneled without MITM")
	}
	setProcessPolicy(true, []string{"Curl"})
	if !processAllowsMitm(request) {
		t.Fatal("allowlisted curl should stay on the MITM path")
	}
}

func TestShortLivedProcessUsesHandshakeCache(t *testing.T) {
	resetProcessNameCache()
	previous := lookupProcessNameFn
	t.Cleanup(func() {
		lookupProcessNameFn = previous
		setProcessPolicy(false, nil)
		resetProcessNameCache()
	})
	var calls int
	lookupProcessNameFn = func(port int) (string, error) {
		calls++
		if calls == 1 && port == 5151 {
			return "curl", nil
		}
		return "", errProcessGone
	}
	captureProcessPort(5151)
	lookupProcessNameFn = func(int) (string, error) {
		calls++
		return "", errProcessGone
	}
	setProcessPolicy(true, []string{"curl"})
	request := &http.Request{RemoteAddr: "127.0.0.1:5151"}
	if !processAllowsMitm(request) {
		t.Fatal("handshake cache should keep curl on the MITM path after the process exits")
	}
	if calls != 1 {
		t.Fatalf("lookups = %d, want 1", calls)
	}
}

func TestProcessCacheExpiresAfterThreeSeconds(t *testing.T) {
	resetProcessNameCache()
	t.Cleanup(resetProcessNameCache)
	now := time.Date(2026, 10, 10, 12, 0, 0, 0, time.UTC)
	rememberProcessName(9, "curl", now)
	if name, ok := cachedProcessName(9, now.Add(2*time.Second)); !ok || name != "curl" {
		t.Fatalf("fresh cache = %q ok=%v", name, ok)
	}
	if _, ok := cachedProcessName(9, now.Add(4*time.Second)); ok {
		t.Fatal("cache should expire after 3 seconds")
	}
}

func TestProcessCacheEvictsOldestPort(t *testing.T) {
	resetProcessNameCache()
	t.Cleanup(resetProcessNameCache)
	now := time.Date(2026, 10, 10, 12, 0, 0, 0, time.UTC)
	for port := 1; port <= processCacheLimit+1; port++ {
		rememberProcessName(port, "proc", now)
	}
	if _, ok := cachedProcessName(1, now); ok {
		t.Fatal("oldest port should be evicted")
	}
	if name, ok := cachedProcessName(processCacheLimit+1, now); !ok || name != "proc" {
		t.Fatal("newest port should stay cached")
	}
}

func TestHTTP3StaysOffUnlessEnhancedOrFlagged(t *testing.T) {
	explicitOff := false
	explicitOn := true
	if http3ShouldListen(false, nil) {
		t.Fatal("system proxy mode must leave HTTP/3 off")
	}
	if !http3ShouldListen(true, nil) {
		t.Fatal("enhanced mode enables HTTP/3")
	}
	if http3ShouldListen(true, &explicitOff) {
		t.Fatal("explicit http3 flag false wins")
	}
	if !http3ShouldListen(false, &explicitOn) {
		t.Fatal("explicit http3 flag true enables the listener")
	}
}
