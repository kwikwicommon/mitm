package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/lqqyt2423/go-mitmproxy/cert"
	"github.com/lqqyt2423/go-mitmproxy/internal/helper"
	log "github.com/sirupsen/logrus"
)

type Options struct {
	// RoundTrip terminates the downstream protocol independently of the upstream.
	RoundTrip           func(*http.Request) (*http.Response, error)
	ServeUpgrade        http.HandlerFunc
	ConnectTimeout      time.Duration
	Debug               int
	Addr                string
	StreamLargeBodies   int64 // 当请求或响应体大于此字节时，转为 stream 模式
	SslInsecure         bool
	CaRootPath          string
	NewCaFunc           func() (cert.CA, error) //创建 Ca 的函数
	Upstream            string
	AcceptOriginRequest func(*http.Request) bool
	RejectRequest       func(*http.Request) bool
	OnClientTLSFailure  func(host string, conn net.Conn, err error)
	ServeSocks5         func(net.Conn)
	ServeLocalTLS       func(net.Conn)
	LogFilePath         string // Path to write logs to file
	DialContext         func(context.Context, string, string) (net.Conn, error)
	ReadHeaderTimeout   time.Duration
	IdleTimeout         time.Duration
	MaxHeaderBytes      int
	MaxHTTP2Streams     uint32
}

type Proxy struct {
	Opts    *Options
	Version string
	Addons  []Addon

	entry           *entry
	attacker        *attacker
	shouldIntercept func(req *http.Request) bool              // req is received by proxy.server
	upstreamProxy   func(req *http.Request) (*url.URL, error) // req is received by proxy.server, not client request
	authProxy       func(res http.ResponseWriter, req *http.Request) (bool, error)
}

// proxy.server req context key
var proxyReqCtxKey = new(struct{})

func NewProxy(opts *Options) (*Proxy, error) {
	if opts.StreamLargeBodies <= 0 {
		opts.StreamLargeBodies = 1024 * 1024 * 5 // default: 5mb
	}

	proxy := &Proxy{
		Opts:    opts,
		Version: "1.8.8",
		Addons:  make([]Addon, 0),
	}

	proxy.entry = newEntry(proxy)

	attacker, err := newAttacker(proxy)
	if err != nil {
		return nil, err
	}
	proxy.attacker = attacker

	return proxy, nil
}

func (proxy *Proxy) AddAddon(addon Addon) {
	proxy.Addons = append(proxy.Addons, addon)
}

func (proxy *Proxy) Start() error {
	proxy.startAttacker()
	return proxy.entry.start()
}

// Serve accepts connections from a caller-owned transport.
func (proxy *Proxy) Serve(listener net.Listener) error {
	proxy.startAttacker()
	return proxy.entry.serve(listener)
}

func (proxy *Proxy) startAttacker() {
	go func() {
		if err := proxy.attacker.start(); err != nil && err != http.ErrServerClosed && err != net.ErrClosed {
			log.Error(err)
		}
	}()
}

func (proxy *Proxy) Close() error {
	_ = proxy.attacker.server.Close()
	_ = proxy.attacker.listener.Close()
	proxy.attacker.client.CloseIdleConnections()
	return proxy.entry.close()
}

func (proxy *Proxy) Shutdown(ctx context.Context) error {
	defer proxy.attacker.listener.Close()
	defer proxy.attacker.client.CloseIdleConnections()
	defer proxy.attacker.server.Close()
	return proxy.entry.shutdown(ctx)
}

func (proxy *Proxy) GetCertificate() x509.Certificate {
	if root := proxy.attacker.ca.GetRootCA(); root != nil {
		return *root
	}
	return x509.Certificate{}
}

func (proxy *Proxy) GetCertificateByCN(commonName string) (*tls.Certificate, error) {
	return proxy.attacker.ca.GetCert(commonName)
}

func (proxy *Proxy) SetShouldInterceptRule(rule func(req *http.Request) bool) {
	proxy.shouldIntercept = rule
}

func (proxy *Proxy) SetUpstreamProxy(fn func(req *http.Request) (*url.URL, error)) {
	proxy.upstreamProxy = fn
}

func (proxy *Proxy) realUpstreamProxy() func(*http.Request) (*url.URL, error) {
	return func(cReq *http.Request) (*url.URL, error) {
		req := cReq.Context().Value(proxyReqCtxKey).(*http.Request)
		return proxy.getUpstreamProxyUrl(req)
	}
}

func (proxy *Proxy) getUpstreamProxyUrl(req *http.Request) (*url.URL, error) {
	if proxy.upstreamProxy != nil {
		return proxy.upstreamProxy(req)
	}
	if len(proxy.Opts.Upstream) > 0 {
		return url.Parse(proxy.Opts.Upstream)
	}
	cReq := &http.Request{URL: &url.URL{Scheme: "https", Host: req.Host}}
	return http.ProxyFromEnvironment(cReq)
}

func (proxy *Proxy) getUpstreamConn(ctx context.Context, req *http.Request) (net.Conn, error) {
	proxyUrl, err := proxy.getUpstreamProxyUrl(req)
	if err != nil {
		return nil, err
	}
	address := helper.CanonicalAddr(req.URL)
	dial := proxy.Opts.DialContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	if proxyUrl != nil {
		return helper.GetProxyConn(ctx, proxyUrl, address, proxy.Opts.SslInsecure, dial)
	}
	return dial(ctx, "tcp", address)
}

func (proxy *Proxy) SetAuthProxy(fn func(res http.ResponseWriter, req *http.Request) (bool, error)) {
	proxy.authProxy = fn
}
