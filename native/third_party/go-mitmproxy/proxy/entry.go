package proxy

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/lqqyt2423/go-mitmproxy/internal/helper"
	log "github.com/sirupsen/logrus"
)

// wrap tcpListener for remote client
type wrapListener struct {
	net.Listener
	proxy *Proxy
}

func (l *wrapListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}

	proxy := l.proxy
	wc := newWrapClientConn(c, proxy)
	connCtx := newConnContext(wc, proxy)
	wc.connCtx = connCtx

	for _, addon := range proxy.Addons {
		addon.ClientConnected(connCtx.ClientConn)
	}

	return wc, nil
}

// wrap tcpConn for remote client
type wrapClientConn struct {
	net.Conn
	r         *bufio.Reader
	proxy     *Proxy
	connCtx   *ConnContext
	firstRead bool
	firstTunnelRead bool

	closeMu   sync.Mutex
	closed    bool
	closeErr  error
	closeChan chan struct{}
}

func newWrapClientConn(c net.Conn, proxy *Proxy) *wrapClientConn {
	return &wrapClientConn{
		Conn:      c,
		r:         bufio.NewReader(c),
		proxy:     proxy,
		closeChan: make(chan struct{}),
	}
}

func (c *wrapClientConn) Peek(n int) ([]byte, error) {
	return c.r.Peek(n)
}

func (c *wrapClientConn) Read(data []byte) (int, error) {
	if !c.firstRead {
		c.firstRead = true
		options := c.proxy.Opts
		if options.ServeSocks5 != nil || options.ServeLocalTLS != nil {
			prefix, err := c.r.Peek(1)
			if err == nil {
				var serve func(net.Conn)
				switch prefix[0] {
				case 5:
					serve = options.ServeSocks5
				case 22:
					serve = options.ServeLocalTLS
				}
				if serve != nil {
					_ = c.Conn.SetReadDeadline(time.Time{})
					serve(&prefixedClientConn{Conn: c.Conn, reader: c.r})
					return 0, io.EOF
				}
			}
		}
	}
	n, err := c.r.Read(data)
	if c.firstTunnelRead && n > 0 {
		c.firstTunnelRead = false
		_ = c.SetReadDeadline(time.Time{})
	}
	return n, err
}

type prefixedClientConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *prefixedClientConn) Read(data []byte) (int, error) {
	return c.reader.Read(data)
}

func (c *wrapClientConn) Close() error {
	c.closeMu.Lock()
	if c.closed {
		c.closeMu.Unlock()
		return c.closeErr
	}
	log.Debugln("in wrapClientConn close", c.connCtx.ClientConn.Conn.RemoteAddr())

	c.closed = true
	c.closeErr = c.Conn.Close()
	c.closeMu.Unlock()
	close(c.closeChan)

	for _, addon := range c.proxy.Addons {
		addon.ClientDisconnected(c.connCtx.ClientConn)
	}

	if c.connCtx.ServerConn != nil && c.connCtx.ServerConn.Conn != nil {
		c.connCtx.ServerConn.Conn.Close()
	}

	return c.closeErr
}

// wrap tcpConn for remote server
type wrapServerConn struct {
	net.Conn
	proxy   *Proxy
	connCtx *ConnContext

	closeMu  sync.Mutex
	closed   bool
	closeErr error
}

func (c *wrapServerConn) Close() error {
	c.closeMu.Lock()
	if c.closed {
		c.closeMu.Unlock()
		return c.closeErr
	}
	log.Debugln("in wrapServerConn close", c.connCtx.ClientConn.Conn.RemoteAddr())

	c.closed = true
	c.closeErr = c.Conn.Close()
	c.closeMu.Unlock()

	for _, addon := range c.proxy.Addons {
		addon.ServerDisconnected(c.connCtx)
	}

	// An upstream Connection: close must not cancel the inbound request while
	// addons are still holding its buffered response. The response writer owns
	// the downstream close after delivering that response.
	if !c.connCtx.closeAfterResponse.Load() {
		if c.connCtx.ClientConn.Tls {
			c.connCtx.ClientConn.Conn.Close()
		} else if client, ok := c.connCtx.ClientConn.Conn.(*wrapClientConn); ok {
			if half, ok := client.Conn.(interface{ CloseRead() error }); ok {
				_ = half.CloseRead()
			}
		}
	}

	return c.closeErr
}

type entry struct {
	proxy  *Proxy
	server *http.Server
}

func newEntry(proxy *Proxy) *entry {
	e := &entry{proxy: proxy}
	e.server = &http.Server{
		Addr:              proxy.Opts.Addr,
		Handler:           e,
		ReadHeaderTimeout: proxy.Opts.ReadHeaderTimeout,
		IdleTimeout:       proxy.Opts.IdleTimeout,
		MaxHeaderBytes:    proxy.Opts.MaxHeaderBytes,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connContextKey, c.(*wrapClientConn).connCtx)
		},
	}
	return e
}

func (e *entry) start() error {
	addr := e.server.Addr
	if addr == "" {
		addr = ":http"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}

	log.Infof("Proxy start listen at %v\n", e.server.Addr)
	return e.serve(ln)
}

func (e *entry) serve(listener net.Listener) error {
	pln := &wrapListener{
		Listener: listener,
		proxy:    e.proxy,
	}
	return e.server.Serve(pln)
}

func (e *entry) close() error {
	return e.server.Close()
}

func (e *entry) shutdown(ctx context.Context) error {
	return e.server.Shutdown(ctx)
}

func (e *entry) ServeHTTP(res http.ResponseWriter, req *http.Request) {
	proxy := e.proxy

	log := log.WithFields(log.Fields{
		"in":   "Proxy.entry.ServeHTTP",
		"host": req.Host,
	})
	// Add entry proxy authentication
	if e.proxy.authProxy != nil {
		b, err := e.proxy.authProxy(res, req)
		if !b {
			log.Errorf("Proxy authentication failed: %s", err.Error())
			httpError(res, "", http.StatusProxyAuthRequired)
			return
		}
	}
	if reject := proxy.Opts.RejectRequest; reject != nil && reject(req) {
		http.Error(res, "Request blocked by ForceSniff Gateway", http.StatusForbidden)
		return
	}
	// proxy via connect tunnel
	if req.Method == "CONNECT" {
		e.handleConnect(res, req)
		return
	}

	if (!req.URL.IsAbs() || req.URL.Host == "") &&
		(proxy.Opts.AcceptOriginRequest == nil || !proxy.Opts.AcceptOriginRequest(req)) {
		res = helper.NewResponseCheck(res)
		for _, addon := range proxy.Addons {
			addon.AccessProxyServer(req, res)
		}
		if res, ok := res.(*helper.ResponseCheck); ok {
			if !res.Wrote {
				res.WriteHeader(400)
				io.WriteString(res, "此为代理服务器，不能直接发起请求")
			}
		}
		return
	}

	if proxy.attacker.handleUpgrade(res, req) {
		return
	}
	if proxy.Opts.RoundTrip == nil {
		proxy.attacker.initHttpDialFn(req)
	}
	proxy.attacker.attack(res, req)
}

func (e *entry) handleConnect(res http.ResponseWriter, req *http.Request) {
	proxy := e.proxy

	log := log.WithFields(log.Fields{
		"in":   "Proxy.entry.handleConnect",
		"host": req.Host,
	})

	shouldIntercept := proxy.shouldIntercept == nil || proxy.shouldIntercept(req)
	f := newFlow()
	f.Request = newRequest(req)
	f.ConnContext = req.Context().Value(connContextKey).(*ConnContext)
	f.ConnContext.Intercept = shouldIntercept
	defer f.finish()

	// trigger addon event Requestheaders
	for _, addon := range proxy.Addons {
		addon.Requestheaders(f)
	}

	if !shouldIntercept {
		log.Debugf("begin transpond %v", req.Host)
		e.directTransfer(res, req, f)
		return
	}

	if proxy.Opts.RoundTrip == nil && f.ConnContext.ClientConn.UpstreamCert {
		e.httpsDialFirstAttack(res, req, f)
		return
	}

	log.Debugf("begin intercept %v", req.Host)
	e.httpsDialLazyAttack(res, req, f)
}

func (e *entry) establishConnection(res http.ResponseWriter, f *Flow) (net.Conn, error) {
	cconn, rw, err := res.(http.Hijacker).Hijack()
	if err != nil {
		res.WriteHeader(502)
		return nil, err
	}
	// Preserve any pipelined ClientHello bytes read by net/http.
	if buffered := rw.Reader.Buffered(); buffered > 0 {
		prefix := make([]byte, buffered)
		if _, err = io.ReadFull(rw.Reader, prefix); err != nil {
			_ = cconn.Close()
			return nil, err
		}
		client := cconn.(*wrapClientConn)
		client.r = bufio.NewReader(io.MultiReader(bytes.NewReader(prefix), client.r))
	}
	_, err = io.WriteString(cconn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	if err != nil {
		cconn.Close()
		return nil, err
	}

	f.Response = &Response{
		StatusCode: 200,
		Header:     make(http.Header),
	}

	// trigger addon event Responseheaders
	for _, addon := range e.proxy.Addons {
		addon.Responseheaders(f)
	}

	return cconn, nil
}

func (e *entry) directTransfer(res http.ResponseWriter, req *http.Request, f *Flow) {
	proxy := e.proxy
	log := log.WithFields(log.Fields{
		"in":   "Proxy.entry.directTransfer",
		"host": req.Host,
	})

	conn, err := proxy.getUpstreamConn(req.Context(), req)
	if err != nil {
		log.Error(err)
		res.WriteHeader(502)
		return
	}
	defer conn.Close()

	cconn, err := e.establishConnection(res, f)
	if err != nil {
		log.Error(err)
		return
	}
	defer cconn.Close()
	if timeout := proxy.Opts.ConnectTimeout; timeout > 0 {
		cconn.(*wrapClientConn).firstTunnelRead = true
		_ = cconn.SetReadDeadline(time.Now().Add(timeout))
	}
	transfer(log, conn, cconn)
}

func (e *entry) httpsDialFirstAttack(res http.ResponseWriter, req *http.Request, f *Flow) {
	proxy := e.proxy
	log := log.WithFields(log.Fields{
		"in":   "Proxy.entry.httpsDialFirstAttack",
		"host": req.Host,
	})

	conn, err := proxy.attacker.httpsDial(req.Context(), req)
	if err != nil {
		log.Error(err)
		res.WriteHeader(502)
		return
	}

	cconn, err := e.establishConnection(res, f)
	if err != nil {
		conn.Close()
		log.Error(err)
		return
	}

	if timeout := proxy.Opts.ConnectTimeout; timeout > 0 {
		_ = cconn.SetReadDeadline(time.Now().Add(timeout))
	}
	peek, err := cconn.(*wrapClientConn).Peek(3)
	if err != nil {
		cconn.Close()
		conn.Close()
		log.Error(err)
		return
	}
	if !helper.IsTls(peek) {
		_ = cconn.SetReadDeadline(time.Time{})
		// todo: http, ws
		transfer(log, conn, cconn)
		cconn.Close()
		conn.Close()
		return
	}

	// is tls
	f.ConnContext.ClientConn.Tls = true
	proxy.attacker.httpsTlsDial(req.Context(), cconn, conn, req.Host)
}

func (e *entry) httpsDialLazyAttack(res http.ResponseWriter, req *http.Request, f *Flow) {
	proxy := e.proxy
	log := log.WithFields(log.Fields{
		"in":   "Proxy.entry.httpsDialLazyAttack",
		"host": req.Host,
	})

	cconn, err := e.establishConnection(res, f)
	if err != nil {
		log.Error(err)
		return
	}

	if timeout := proxy.Opts.ConnectTimeout; timeout > 0 {
		_ = cconn.SetReadDeadline(time.Now().Add(timeout))
	}
	peek, err := cconn.(*wrapClientConn).Peek(3)
	if err != nil {
		cconn.Close()
		log.Error(err)
		return
	}

	if !helper.IsTls(peek) {
		_ = cconn.SetReadDeadline(time.Time{})
		// todo: http, ws
		conn, err := proxy.attacker.httpsDial(req.Context(), req)
		if err != nil {
			cconn.Close()
			log.Error(err)
			return
		}
		transfer(log, conn, cconn)
		conn.Close()
		cconn.Close()
		return
	}

	// is tls
	f.ConnContext.ClientConn.Tls = true
	proxy.attacker.httpsLazyAttack(req.Context(), cconn, req)
}
