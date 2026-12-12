package mitm

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lqqyt2423/go-mitmproxy/cert"
	"github.com/lqqyt2423/go-mitmproxy/proxy"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const mobileGatewayAuthority = "forcesniff-gateway.invalid:80"

type InProcessProxyOptions struct {
	DialContext  func(context.Context, string, string) (net.Conn, error)
	InterceptTLS bool
}

type InProcessProxy struct {
	entry    *memoryIngress
	gateway  *memoryIngress
	proxy    *proxy.Proxy
	http3    *http3.Server
	consumer *runtimeEventConsumer
	close    sync.Once
	quicMu   sync.Mutex
	closed   bool
	options  InProcessProxyOptions
}

var inProcessCapture atomic.Bool

func StartInProcessProxy(options InProcessProxyOptions) (*InProcessProxy, error) {
	if options.DialContext == nil {
		return nil, errors.New("standalone capture requires an isolated outbound dialer")
	}
	if options.InterceptTLS && !CaptureCertificateAvailable() {
		return nil, errors.New("standalone HTTPS capture requires an active device certificate")
	}
	proxyMu.Lock()
	defer proxyMu.Unlock()
	if mitmProxy != nil || inProcessCapture.Load() {
		return nil, errors.New("another capture proxy is already running")
	}
	inProcessCapture.Store(true)
	consumer := captureRuntimeEventConsumer()
	entry := newMemoryIngress("forcesniff-ingress")
	gateway := newMemoryIngress("forcesniff-gateway")
	if _, err := runtimeProxyGateway.startWithListener(gateway, options.DialContext, false); err != nil {
		_ = entry.Close()
		_ = gateway.Close()
		inProcessCapture.Store(false)
		return nil, err
	}
	instance := &InProcessProxy{entry: entry, gateway: gateway, consumer: consumer, options: options}
	opts := &proxy.Options{
		Addr:              "forcesniff-ingress",
		StreamLargeBodies: mobileBodyPreviewBytes,
		SslInsecure:       true,
		Upstream:          "http://" + mobileGatewayAuthority,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" || address != mobileGatewayAuthority {
				return nil, errors.New("in-process ingress cannot dial the network")
			}
			return gateway.dial(ctx)
		},
		NewCaFunc: func() (cert.CA, error) { return captureCA{}, nil },
		RejectRequest: func(req *http.Request) bool {
			return gatewayRuleWithPolicy(req.Context(), upstreamRequestHost(req)).Action == "block"
		},
		OnClientTLSFailure: func(authority string, conn net.Conn, err error) {
			captureClientTLSFailureForConsumer(consumer, authority, conn, err)
		},
		ReadHeaderTimeout:  10 * time.Second,
		IdleTimeout:        30 * time.Second,
		MaxHeaderBytes:     32 << 10,
		MaxHTTP2Streams:    8,
	}
	runtimeProxyGateway.bindIngress(opts, consumer)
	p, err := proxy.NewProxy(opts)
	if err != nil {
		_ = entry.Close()
		_ = gateway.Close()
		runtimeProxyGateway.stop()
		inProcessCapture.Store(false)
		return nil, err
	}
	p.SetShouldInterceptRule(func(req *http.Request) bool {
		return options.InterceptTLS && CaptureCertificateAvailable() && !gatewayBypassesSSL(req.Host)
	})
	p.AddAddon(&ForceSniffAddon{
		standalone:   true,
		eventContext: withRuntimeEventConsumer(context.Background(), consumer),
	})
	instance.proxy = p
	safeGo("mobile-proxy", func() { _ = p.Serve(entry) }, func() { _ = p.Close() })
	return instance, nil
}

func (p *InProcessProxy) Open(ctx context.Context) (net.Conn, error) {
	return p.entry.dial(ctx)
}

func (p *InProcessProxy) ServeQUIC(packet net.PacketConn) error {
	p.quicMu.Lock()
	defer p.quicMu.Unlock()
	if p.closed || p.http3 != nil || !p.options.InterceptTLS || !CaptureCertificateAvailable() {
		return errors.New("standalone HTTP/3 capture is unavailable")
	}
	server := &http3.Server{
		TLSConfig: newHTTP3TLSConfig(captureCA{}.GetCert),
		QUICConfig: &quic.Config{
			MaxIncomingStreams:             8,
			MaxIncomingUniStreams:          8,
			InitialStreamReceiveWindow:     64 << 10,
			MaxStreamReceiveWindow:         256 << 10,
			InitialConnectionReceiveWindow: 128 << 10,
			MaxConnectionReceiveWindow:     512 << 10,
			MaxIdleTimeout:                 30 * time.Second,
		},
		MaxHeaderBytes: 32 << 10,
		Handler:        bindHTTP3Handler(p.consumer),
	}
	p.http3 = server
	safeGo("mobile-quic", func() { _ = server.Serve(packet) }, func() { _ = packet.Close() })
	return nil
}

func (p *InProcessProxy) Close() {
	p.close.Do(func() {
		proxyMu.Lock()
		defer proxyMu.Unlock()
		ReleasePendingRequests()
		p.quicMu.Lock()
		p.closed = true
		if p.http3 != nil {
			_ = p.http3.Close()
		}
		p.quicMu.Unlock()
		_ = p.entry.Close()
		_ = p.gateway.Close()
		_ = p.proxy.Close()
		runtimeProxyGateway.stop()
		inProcessCapture.Store(false)
	})
}

type memoryIngress struct {
	address  memoryAddress
	capacity int
	mu       sync.Mutex
	done     chan struct{}
	incoming chan *memoryIngressConn
	active   map[*memoryIngressConn]struct{}
	closed   bool
}

func newMemoryIngress(name string) *memoryIngress {
	return newBoundedIngress(name, 8, 64)
}

func newBoundedIngress(name string, backlog, capacity int) *memoryIngress {
	return &memoryIngress{
		capacity: capacity,
		address:  memoryAddress(name),
		done:     make(chan struct{}),
		incoming: make(chan *memoryIngressConn, backlog),
		active:   make(map[*memoryIngressConn]struct{}),
	}
}

func (listener *memoryIngress) dial(ctx context.Context) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	listener.mu.Lock()
	defer listener.mu.Unlock()
	if listener.closed {
		return nil, net.ErrClosed
	}
	if len(listener.incoming) == cap(listener.incoming) || len(listener.active) >= listener.capacity {
		return nil, errors.New("in-process ingress is at capacity")
	}
	client, server := net.Pipe()
	connection := &memoryIngressConn{Conn: server, listener: listener}
	listener.active[connection] = struct{}{}
	listener.incoming <- connection
	return client, nil
}

func (listener *memoryIngress) Accept() (net.Conn, error) {
	select {
	case <-listener.done:
		return nil, net.ErrClosed
	case connection := <-listener.incoming:
		return connection, nil
	}
}

func (listener *memoryIngress) Close() error {
	listener.mu.Lock()
	if listener.closed {
		listener.mu.Unlock()
		return nil
	}
	listener.closed = true
	close(listener.done)
	active := listener.active
	listener.active = make(map[*memoryIngressConn]struct{})
	listener.mu.Unlock()
	for connection := range active {
		_ = connection.Close()
	}
	for {
		select {
		case <-listener.incoming:
		default:
			return nil
		}
	}
}

func (listener *memoryIngress) Addr() net.Addr { return listener.address }

type memoryAddress string

func (memoryAddress) Network() string     { return "memory" }
func (addr memoryAddress) String() string { return string(addr) }

type memoryIngressConn struct {
	net.Conn
	listener *memoryIngress
}

func (conn *memoryIngressConn) Close() error {
	err := conn.Conn.Close()
	conn.listener.mu.Lock()
	delete(conn.listener.active, conn)
	conn.listener.mu.Unlock()
	return err
}
