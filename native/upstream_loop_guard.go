package mitm

import (
	"context"
	"fmt"
	"net"
)

// Validate the connected address so DNS aliases and DNS rebinding cannot bypass
// the guard. No HTTP, TLS, or SOCKS handshake bytes are sent to our listener.
func (g *runtimeGateway) dialGuardedTCP(ctx context.Context, network, address string) (net.Conn, error) {
	g.mu.Lock()
	dial := g.outboundDial
	g.mu.Unlock()
	if dial == nil {
		if deviceCaptureRuntime() {
			return nil, fmt.Errorf("the protected device gateway is unavailable")
		}
		dial = gatewayDialer().DialContext
	}
	conn, err := dial(ctx, network, address)
	if err != nil {
		return nil, err
	}
	if g.isProxyListenerAddress(conn.RemoteAddr()) {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream connection to the capture proxy listener is not allowed")
	}
	return conn, nil
}

func (g *runtimeGateway) isProxyListenerAddress(address net.Addr) bool {
	remote, ok := address.(*net.TCPAddr)
	if !ok {
		return false
	}
	g.mu.Lock()
	var gatewayAddress net.Addr
	if g.listener != nil {
		gatewayAddress = g.listener.Addr()
	}
	g.mu.Unlock()
	if gateway, ok := gatewayAddress.(*net.TCPAddr); ok &&
		gateway.Port == remote.Port && gateway.IP.Equal(remote.IP) {
		return true
	}
	captureModes.mu.Lock()
	port := captureModes.port
	captureModes.mu.Unlock()
	if port <= 0 || remote.Port != port {
		return false
	}
	host, _, err := net.SplitHostPort(listenAddress(port))
	if err != nil {
		return false
	}
	bound := net.ParseIP(host)
	if bound == nil {
		return false
	}
	if !bound.IsUnspecified() {
		return bound.Equal(remote.IP)
	}
	if remote.IP.IsLoopback() {
		return true
	}
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		// Fail closed for the capture port if local interfaces cannot be read.
		return true
	}
	for _, address := range addresses {
		ip, _, err := net.ParseCIDR(address.String())
		if err == nil && ip.Equal(remote.IP) {
			return true
		}
	}
	return false
}

type guardedProxyDialer struct{}

func (guardedProxyDialer) Dial(network, address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), runtimeGatewayDialTimeout)
	defer cancel()
	return runtimeProxyGateway.dialGuardedTCP(ctx, network, address)
}

func (guardedProxyDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return runtimeProxyGateway.dialGuardedTCP(ctx, network, address)
}
