package mitm

import (
	"net"
	"net/http"
	"regexp"

	"github.com/lqqyt2423/go-mitmproxy/proxy"
)

const forcesniffTunnelDeviceHeader = "X-ForceSniff-Tunnel-Device"

var mobileTunnelDeviceID = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

func mobileTunnelConnect(request *http.Request) bool {
	return request != nil && request.Method == http.MethodConnect &&
		mobileTunnelSource(request.Header, request.RemoteAddr) != ""
}

func mobileTunnelSource(headers http.Header, remoteAddress string) string {
	values := headers.Values(forcesniffTunnelDeviceHeader)
	if len(values) != 1 || !mobileTunnelDeviceID.MatchString(values[0]) {
		return ""
	}
	host, _, err := net.SplitHostPort(remoteAddress)
	address := net.ParseIP(host)
	if err != nil || address == nil || !address.IsLoopback() {
		return ""
	}
	return values[0]
}

// The loopback tunnel's connection identity is kept outside HTTP headers so
// inner TLS requests retain it and the original server never receives it.
func (a *ForceSniffAddon) recordMobileTunnelSource(flow *proxy.Flow) {
	if flow.Request == nil {
		return
	}
	defer flow.Request.Header.Del(forcesniffTunnelDeviceHeader)
	client := flowClientConn(flow)
	if client == nil || client.Conn == nil {
		return
	}
	device := mobileTunnelSource(flow.Request.Header, client.Conn.RemoteAddr().String())
	if device != "" {
		a.clientSources.Store(client, device)
	}
}
