package mitm

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/lqqyt2423/go-mitmproxy/proxy"
)

func TestMobileTunnelHeaderBecomesSourceMetadata(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)
	recordObservedTrafficForTest()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(forcesniffTunnelDeviceHeader) != "" {
			t.Error("internal device identity reached the origin")
		}
		_, _ = io.WriteString(w, "delivered")
	}))
	defer origin.Close()
	port := reservePort(t)
	if err := StartProxyServer(port); err != nil {
		t.Fatal(err)
	}
	address, _ := url.Parse("http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	transport := &http.Transport{Proxy: http.ProxyURL(address)}
	defer transport.CloseIdleConnections()
	request, _ := http.NewRequest("GET", origin.URL, nil)
	request.Header.Set(forcesniffTunnelDeviceHeader, "paired-phone")
	response, err := (&http.Client{Transport: transport, Timeout: 5 * time.Second}).Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	cacheMutex.Lock()
	defer cacheMutex.Unlock()
	if len(requestCache) != 1 || requestCache[0].SourceProvenance["deviceId"] != "paired-phone" {
		t.Fatalf("source metadata not retained: %v", requestCache)
	}
	if responseCache[0].SourceProvenance["deviceId"] != "paired-phone" {
		t.Fatal("response lost the tunnel device identity")
	}
}

func TestMobileTunnelIdentitySurvivesConnectAndIsReleased(t *testing.T) {
	resetProxyStateForTest()
	t.Cleanup(resetProxyStateForTest)
	recordObservedTrafficForTest()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	peer, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := &proxy.ClientConn{Conn: conn}
	addon := &ForceSniffAddon{}
	connect := &proxy.Flow{ConnContext: &proxy.ConnContext{ClientConn: client},
		Request: &proxy.Request{Method: http.MethodConnect, Header: http.Header{}}}
	connect.Request.Header.Set(forcesniffTunnelDeviceHeader, "paired-phone")
	addon.Requestheaders(connect)
	if connect.Request.Header.Get(forcesniffTunnelDeviceHeader) != "" {
		t.Fatal("CONNECT metadata was not removed")
	}
	request, _ := http.NewRequest("GET", "https://example.test/", nil)
	flow := &proxy.Flow{ConnContext: connect.ConnContext, Request: &proxy.Request{
		Method: request.Method, URL: request.URL, Header: request.Header, Proto: "HTTP/1.1"}}
	addon.Request(flow)
	cacheMutex.Lock()
	device := requestCache[len(requestCache)-1].SourceProvenance["deviceId"]
	cacheMutex.Unlock()
	if device != "paired-phone" {
		t.Fatal("inner TLS request lost CONNECT identity")
	}
	addon.ClientDisconnected(client)
	if _, ok := addon.clientSources.Load(client); ok {
		t.Fatal("closed tunnel retained connection metadata")
	}
}

func TestMobileTunnelConnectUsesMobileApplicationScope(t *testing.T) {
	setProcessPolicy(true, nil)
	t.Cleanup(func() { setProcessPolicy(false, nil) })
	for _, item := range []struct {
		name, method, remote, device string
		duplicate, allowed           bool
	}{
		{name: "loopback IPv4", method: "CONNECT", remote: "127.0.0.1:5151", device: "paired-phone", allowed: true},
		{name: "loopback IPv6", method: "CONNECT", remote: "[::1]:5151", device: "paired-phone", allowed: true},
		{name: "LAN peer", method: "CONNECT", remote: "192.0.2.1:5151", device: "paired-phone"},
		{name: "ordinary request", method: "GET", remote: "127.0.0.1:5151", device: "paired-phone"},
		{name: "missing device", method: "CONNECT", remote: "127.0.0.1:5151"},
		{name: "invalid device", method: "CONNECT", remote: "127.0.0.1:5151", device: "paired phone"},
		{name: "duplicate device", method: "CONNECT", remote: "127.0.0.1:5151", device: "paired-phone", duplicate: true},
	} {
		t.Run(item.name, func(t *testing.T) {
			request := &http.Request{Method: item.method, RemoteAddr: item.remote, Header: make(http.Header)}
			if item.device != "" {
				request.Header.Set(forcesniffTunnelDeviceHeader, item.device)
			}
			if item.duplicate {
				request.Header.Add(forcesniffTunnelDeviceHeader, item.device)
			}
			if got := processAllowsMitm(request); got != item.allowed {
				t.Fatalf("processAllowsMitm = %v, want %v", got, item.allowed)
			}
		})
	}
}
