package mitm

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"sync"
	"time"

	mitmproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	xproxy "golang.org/x/net/proxy"
)

const (
	forcesniffUpstreamProtocolHeader = "X-ForceSniff-Upstream-Protocol"
	forcesniffUpstreamTLSInfoHeader  = "X-ForceSniff-Upstream-Tls-Info"
	forcesniffUpstreamTimingHeader   = "X-ForceSniff-Upstream-Timing"
	forcesniffRequestIDHeader        = "X-ForceSniff-Request-Id"
	forcesniffRequestActionHeader    = "X-ForceSniff-Request-Action"
	forcesniffTrafficPolicyHeader    = "X-ForceSniff-Traffic-Policy"
	runtimeGatewayDialTimeout        = 30 * time.Second
	runtimeConnectPeekTimeout        = 30 * time.Second
)

var runtimeProxyGateway runtimeGateway

type requestTimingContextKey struct{}

type requestTimingTracker struct {
	mu                  sync.Mutex
	startedAt           time.Time
	dnsStart            time.Time
	dnsDone             time.Time
	connectStart        time.Time
	connectDone         time.Time
	tlsStart            time.Time
	tlsDone             time.Time
	gotConnAt           time.Time
	wroteRequestAt      time.Time
	firstResponseByteAt time.Time
	connectionReused    bool
	connectionWasIdle   *bool
}

type runtimeGateway struct {
	mu             sync.Mutex
	server         *http.Server
	listener       net.Listener
	address        string
	gatewayCert    *tls.Certificate
	httpTransport  *http.Transport
	http3Transport *http3.Transport
	outboundDial   func(context.Context, string, string) (net.Conn, error)
	interceptTLS   bool
}

func newRequestTimingTracker() *requestTimingTracker {
	return &requestTimingTracker{startedAt: time.Now()}
}

func requestTimingTrackerFromContext(ctx context.Context) *requestTimingTracker {
	if ctx == nil {
		return nil
	}
	tracker, _ := ctx.Value(requestTimingContextKey{}).(*requestTimingTracker)
	return tracker
}

func (t *requestTimingTracker) clientTrace() *httptrace.ClientTrace {
	if t == nil {
		return nil
	}

	return &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) {
			t.markDNSStart(time.Now())
		},
		DNSDone: func(httptrace.DNSDoneInfo) {
			t.markDNSDone(time.Now())
		},
		ConnectStart: func(_, _ string) {
			t.markConnectStart(time.Now())
		},
		ConnectDone: func(_, _ string, _ error) {
			t.markConnectDone(time.Now())
		},
		TLSHandshakeStart: func() {
			t.markTLSStart(time.Now())
		},
		TLSHandshakeDone: func(tls.ConnectionState, error) {
			t.markTLSDone(time.Now())
		},
		GotConn: func(info httptrace.GotConnInfo) {
			t.markGotConn(time.Now(), info.Reused, info.WasIdle)
		},
		WroteRequest: func(httptrace.WroteRequestInfo) {
			t.markWroteRequest(time.Now())
		},
		GotFirstResponseByte: func() {
			t.markFirstResponseByte(time.Now())
		},
	}
}

func (t *requestTimingTracker) markDNSStart(value time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.dnsStart.IsZero() {
		t.dnsStart = value
	}
}

func (t *requestTimingTracker) markDNSDone(value time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.dnsDone.IsZero() {
		t.dnsDone = value
	}
}

func (t *requestTimingTracker) markConnectStart(value time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.connectStart.IsZero() {
		t.connectStart = value
	}
}

func (t *requestTimingTracker) markConnectDone(value time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.connectDone.IsZero() {
		t.connectDone = value
	}
}

func (t *requestTimingTracker) markTLSStart(value time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.tlsStart.IsZero() {
		t.tlsStart = value
	}
}

func (t *requestTimingTracker) markTLSDone(value time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.tlsDone.IsZero() {
		t.tlsDone = value
	}
}

func (t *requestTimingTracker) markGotConn(value time.Time, reused bool, wasIdle bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.gotConnAt.IsZero() {
		t.gotConnAt = value
	}
	t.connectionReused = reused
	idle := wasIdle
	t.connectionWasIdle = &idle
}

func (t *requestTimingTracker) markWroteRequest(value time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.wroteRequestAt.IsZero() {
		t.wroteRequestAt = value
	}
}

func (t *requestTimingTracker) markFirstResponseByte(value time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.firstResponseByteAt.IsZero() {
		t.firstResponseByteAt = value
	}
}

func (t *requestTimingTracker) snapshot(protocol string) *RequestTiming {
	if t == nil {
		return nil
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	timing := &RequestTiming{
		DNSMs:               durationMillisPtr(t.dnsStart, t.dnsDone),
		ConnectMs:           durationMillisPtr(t.connectStart, t.connectDone),
		TLSMs:               durationMillisPtr(t.tlsStart, t.tlsDone),
		RequestSendMs:       durationMillisPtr(t.connectionReadyAt(), t.wroteRequestAt),
		TTFBMs:              durationMillisPtr(t.wroteRequestAt, t.firstResponseByteAt),
		FirstResponseByteAt: formatOptionalTimestamp(t.firstResponseByteAt),
		Protocol:            protocol,
		ConnectionReused:    t.connectionReused,
		ConnectionWasIdle:   t.connectionWasIdle,
	}
	if t.connectionReused {
		timing.DNSMs = nil
		timing.ConnectMs = nil
		timing.TLSMs = nil
	}
	if strings.HasPrefix(strings.ToUpper(protocol), "HTTP/2") &&
		t.connectionReused &&
		t.connectionWasIdle != nil &&
		!*t.connectionWasIdle {
		timing.HTTP2Multiplexed = true
	}
	if !t.firstResponseByteAt.IsZero() {
		total := t.firstResponseByteAt.Sub(t.startedAt).Milliseconds()
		if total >= 0 {
			timing.TotalMs = &total
		}
	}
	return timing
}

func (t *requestTimingTracker) connectionReadyAt() time.Time {
	if !t.tlsDone.IsZero() {
		return t.tlsDone
	}
	if !t.connectDone.IsZero() {
		return t.connectDone
	}
	if !t.gotConnAt.IsZero() {
		return t.gotConnAt
	}
	return t.startedAt
}

func durationMillisPtr(start time.Time, end time.Time) *int64 {
	if start.IsZero() || end.IsZero() {
		return nil
	}
	value := end.Sub(start).Milliseconds()
	if value < 0 {
		return nil
	}
	return &value
}

func formatOptionalTimestamp(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return value.UTC().Format(time.RFC3339Nano)
}

func (g *runtimeGateway) start() (string, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", fmt.Errorf("failed to start runtime gateway listener: %w", err)
	}
	return g.startWithListener(listener, nil, true)
}

func (g *runtimeGateway) startWithListener(listener net.Listener, outboundDial func(context.Context, string, string) (net.Conn, error), interceptTLS bool) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.server != nil {
		_ = listener.Close()
		if outboundDial != nil || g.outboundDial != nil {
			return "", fmt.Errorf("another runtime gateway is already running")
		}
		return g.address, nil
	}

	serverContext := withRuntimeEventConsumer(context.Background(), captureRuntimeEventConsumer())
	certificate, err := generateRuntimeGatewayCertificate()
	if err != nil {
		_ = listener.Close()
		return "", fmt.Errorf("failed to generate runtime gateway certificate: %w", err)
	}
	g.gatewayCert = &certificate
	g.outboundDial = outboundDial
	g.interceptTLS = interceptTLS

	g.httpTransport = &http.Transport{
		Proxy:                 g.resolveExternalUpstreamProxy,
		DialContext:           g.dialTCPContext,
		DialTLSContext:        g.dialTLSContext,
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		ResponseHeaderTimeout: 30 * time.Second,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: false,
			MinVersion:         tls.VersionTLS12,
		},
	}
	g.http3Transport = &http3.Transport{
		TLSClientConfig: &tls.Config{
			NextProtos:         []string{http3.NextProtoH3},
			InsecureSkipVerify: false,
			MinVersion:         tls.VersionTLS13,
		},
		Dial: g.dialQUICContext,
	}
	g.server = &http.Server{
		Handler:           http.HandlerFunc(g.serveHTTP),
		ReadHeaderTimeout: 30 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return serverContext },
	}
	g.listener = listener
	g.address = "http://" + listener.Addr().String()
	if outboundDial != nil {
		g.address = "http://" + mobileGatewayAuthority
		g.httpTransport.MaxIdleConns = 16
		g.httpTransport.MaxIdleConnsPerHost = 2
		g.httpTransport.MaxResponseHeaderBytes = 32 << 10
		g.server.MaxHeaderBytes = 32 << 10
		g.server.IdleTimeout = 30 * time.Second
	}

	go func(server *http.Server, ln net.Listener) {
		if err := server.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("[PROXY] runtime gateway stopped with error: %v", err)
		}
	}(g.server, listener)

	if outboundDial != nil {
		return g.address, nil
	}
	if err := waitForHTTPServer(listener.Addr().String()); err != nil {
		_ = g.server.Close()
		g.closeTransports()
		g.server = nil
		g.listener = nil
		g.address = ""
		g.gatewayCert = nil
		return "", err
	}

	log.Printf("[PROXY] runtime gateway listening on %s", g.address)
	return g.address, nil
}

func (g *runtimeGateway) stop() {
	g.mu.Lock()
	server := g.server
	if server == nil {
		g.mu.Unlock()
		return
	}
	g.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if err := server.Shutdown(ctx); err != nil {
		_ = server.Close()
	}
	if program := activePolicy.Load(); program != nil {
		program.transports.stop()
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	if g.server != server {
		return
	}
	g.closeTransports()
	g.server = nil
	g.listener = nil
	g.address = ""
	g.gatewayCert = nil
	g.outboundDial = nil
	log.Printf("[PROXY] runtime gateway stopped")
}

func (g *runtimeGateway) closeTransports() {
	if g.httpTransport != nil {
		g.httpTransport.CloseIdleConnections()
		g.httpTransport = nil
	}
	if g.http3Transport != nil {
		_ = g.http3Transport.Close()
		g.http3Transport = nil
	}
}

func (g *runtimeGateway) currentTransports() (*http.Transport, *http3.Transport, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.server == nil || g.httpTransport == nil {
		return nil, nil, fmt.Errorf("runtime gateway is not running")
	}
	return g.httpTransport, g.http3Transport, nil
}

func (g *runtimeGateway) currentGatewayCertificate() (tls.Certificate, error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.server == nil || g.gatewayCert == nil {
		return tls.Certificate{}, fmt.Errorf("runtime gateway certificate is not initialized")
	}
	return *g.gatewayCert, nil
}

func (g *runtimeGateway) serveHTTP(res http.ResponseWriter, req *http.Request) {
	if req.Method == http.MethodConnect {
		g.serveConnect(res, req)
		return
	}

	if req.URL == nil || req.URL.Scheme == "" || req.URL.Host == "" {
		http.Error(res, "runtime gateway requires absolute URLs", http.StatusBadRequest)
		return
	}
	req = req.WithContext(contextWithPolicy(req.Context(), policyForGatewayRequest(req)))
	silent := gatewayRuleWithPolicy(req.Context(), req.URL.Host).Action == "silent"

	var requestBody []byte
	var err error
	streaming := shouldStreamGatewayRequest(req)
	if !streaming {
		requestBody, err = readGatewayRequestBody(req)
	}
	if err != nil {
		statusCode := http.StatusBadGateway
		if isGatewayBodyLimitError(err) {
			statusCode = http.StatusRequestEntityTooLarge
		}
		http.Error(res, err.Error(), statusCode)
		return
	}
	trace := newTrafficPolicyTrace()
	requestHost := req.URL.Host
	if requestHost == "" {
		requestHost = req.Host
	}
	if !silent {
		requestLength := len(requestBody)
		if streaming {
			requestLength = int(max(0, min(req.ContentLength, int64(gatewayBodyLimit()))))
		}
		if err := applyRequestThrottleWithContext(req.Context(), requestLength, trace, requestHost); err != nil {
			http.Error(res, err.Error(), http.StatusBadGateway)
			return
		}
	}

	requestID := requestIDFromHeader(req.Header.Get(forcesniffRequestIDHeader))
	upstreamReq := cloneGatewayRequest(req, requestBody)
	if streaming {
		upstreamReq.Body = req.Body
		upstreamReq.GetBody = nil
		upstreamReq.ContentLength = req.ContentLength
	}
	if silent {
		upstreamReq = applyLocalReverseProxyEntry(upstreamReq)
	} else {
		upstreamReq = applyReverseProxyRule(upstreamReq)
	}
	resp, usedProtocol, tlsInfo, timing, err := g.roundTrip(upstreamReq, trace)
	if err != nil {
		log.Printf("[PROXY] runtime gateway round trip failed for %s: %v", req.URL.String(), err)
		if !silent {
			setUpstreamFailureHeader(res.Header(), requestID, err)
			if encoded := encodeTimingMetadata(timing); encoded != "" {
				res.Header().Set(forcesniffUpstreamTimingHeader, encoded)
			}
		}
		http.Error(res, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	filterHTTP3Advertisement(requestHost, resp.Header)
	if !silent {
		if err := rewriteSSEResponseWithContext(req.Context(), resp, requestID); err != nil {
			log.Printf("[PROXY] runtime gateway SSE rewrite failed for %s: %v", req.URL.String(), err)
			http.Error(res, err.Error(), http.StatusBadGateway)
			return
		}
		if err := applyResponseThrottleWithContext(req.Context(), resp, trace, requestHost); err != nil {
			http.Error(res, err.Error(), http.StatusBadGateway)
			return
		}
	}

	clearUpstreamFailureHeader(resp.Header)
	clearUpstreamFailureHeader(resp.Trailer)
	copyHeader(res.Header(), resp.Header)
	if !silent && usedProtocol != "" {
		res.Header().Set(forcesniffUpstreamProtocolHeader, usedProtocol)
	}
	if !silent && tlsInfo != nil {
		if encoded := encodeTLSInfoMetadata(tlsInfo); encoded != "" {
			res.Header().Set(forcesniffUpstreamTLSInfoHeader, encoded)
		}
	}
	if !silent && timing != nil {
		if encoded := encodeTimingMetadata(timing); encoded != "" {
			res.Header().Set(forcesniffUpstreamTimingHeader, encoded)
		}
	}
	if !silent {
		setResponseTrafficPolicyHeader(res.Header(), trace)
	}

	for name := range resp.Trailer {
		res.Header().Add("Trailer", name)
	}
	if len(resp.Trailer) > 0 {
		res.Header().Del("Content-Length")
	}
	res.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(http3FlushWriter{res}, resp.Body); err != nil {
		log.Printf("[PROXY] runtime gateway response copy failed for %s: %v", req.URL.String(), err)
		panic(http.ErrAbortHandler)
	}
	for name, values := range resp.Trailer {
		res.Header()[name] = append([]string(nil), values...)
	}
}

func (g *runtimeGateway) serveConnect(res http.ResponseWriter, req *http.Request) {
	hijacker, ok := res.(http.Hijacker)
	if !ok {
		http.Error(res, "hijacking not supported", http.StatusInternalServerError)
		return
	}

	clientConn, hijacked, err := hijacker.Hijack()
	if err != nil {
		return
	}

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		clientConn.Close()
		return
	}

	targetAddress := canonicalConnectAddress(req.Host)
	reader := bufio.NewReader(clientConn)
	if hijacked != nil && hijacked.Reader != nil {
		reader = hijacked.Reader
	}
	streamConn := &bufferedConn{
		Conn:   clientConn,
		reader: reader,
	}

	ctx := req.Context()
	req = req.WithContext(contextWithPolicy(ctx, policyForGatewayRequest(req)))
	g.mu.Lock()
	interceptTLS := g.interceptTLS
	g.mu.Unlock()
	bypassSSL := !interceptTLS || !CaptureCertificateAvailable() || gatewayBypassesSSLWithPolicy(req.Context(), req.Host)
	passthrough := func() {
		targetConn, err := dialConnectTarget(req.Context(), targetAddress)
		if err != nil {
			clientConn.Close()
			return
		}
		go transferBidirectional(streamConn, targetConn)
	}
	if gatewayRuleWithPolicy(req.Context(), req.Host).Action == "silent" {
		passthrough()
		return
	}

	_ = clientConn.SetReadDeadline(time.Now().Add(runtimeConnectPeekTimeout))
	peek, err := reader.Peek(3)
	_ = clientConn.SetReadDeadline(time.Time{})
	if err != nil {
		if bypassSSL {
			passthrough()
			return
		}
		clientConn.Close()
		return
	}
	if bypassSSL {
		if looksLikeTLS(peek) {
			passthrough()
			return
		}
		var httpRequest bool
		reader, httpRequest = sniffHTTPConnectRequest(reader)
		streamConn.reader = reader
		if !httpRequest {
			passthrough()
			return
		}
	}

	if looksLikeTLS(peek) {
		if err := g.serveTLSConnect(ctx, streamConn, targetAddress); err != nil {
			log.Printf("[PROXY] runtime gateway TLS connect failed for %s: %v", targetAddress, err)
		}
		return
	}

	if err := g.serveHTTPStream(ctx, streamConn, targetAddress, "http"); err != nil {
		log.Printf("[PROXY] runtime gateway HTTP connect failed for %s: %v", targetAddress, err)
	}
}

func (g *runtimeGateway) roundTrip(
	req *http.Request,
	trace *TrafficPolicyTrace,
) (*http.Response, string, *TLSInfo, *RequestTiming, error) {
	httpTransport, http3Transport, err := g.currentTransports()
	if err != nil {
		return nil, "", nil, nil, err
	}

	var release func()
	if program := policyFromContext(req.Context()); program != nil {
		var entry *policyTransports
		entry, release = program.transports.acquire(httpTransport, http3Transport)
		httpTransport, http3Transport = entry.http, entry.http3
		defer func() {
			if release != nil {
				release()
			}
		}()
	}
	attachLease := func(response *http.Response) {
		if release != nil && response.Body != nil {
			response.Body = &policyTransportBody{ReadCloser: response.Body, release: release}
			release = nil
		}
	}
	ctx := withTrafficPolicyTrace(req.Context(), trace)
	if http3Transport != nil && g.shouldUseHTTP3(req) &&
		(req.Body == nil || req.Body == http.NoBody || req.GetBody != nil || req.ContentLength == 0) {
		http3Req, err := rewindGatewayRequest(req)
		if err != nil {
			return nil, "", nil, nil, err
		}
		http3Tracker := newRequestTimingTracker()
		traceContext := context.WithValue(ctx, requestTimingContextKey{}, http3Tracker)
		http3Req = http3Req.WithContext(
			httptrace.WithClientTrace(traceContext, http3Tracker.clientTrace()),
		)
		resp, err := http3Transport.RoundTrip(http3Req)
		if err == nil {
			attachLease(resp)
			protocol := resolveUpstreamProtocol(resp.Proto, "HTTP/3")
			http3Tracker.markFirstResponseByte(time.Now())
			return resp, protocol, extractTLSInfo(resp.TLS), http3Tracker.snapshot(protocol), nil
		}
		http3Tracker.mu.Lock()
		connectionEstablished := !http3Tracker.gotConnAt.IsZero()
		http3Tracker.mu.Unlock()
		// GotConn runs before the HTTP/3 request stream can send headers. After
		// that point an error cannot prove the origin did not process the request.
		if connectionEstablished || req.Context().Err() != nil {
			return nil, "HTTP/3", nil, http3Tracker.snapshot("HTTP/3"), err
		}
		log.Printf("[PROXY] HTTP/3 upstream fallback for %s: %v", req.URL.String(), err)
	}

	httpReq, err := rewindGatewayRequest(req)
	if err != nil {
		return nil, "", nil, nil, err
	}
	tracker := newRequestTimingTracker()
	traceContext := context.WithValue(ctx, requestTimingContextKey{}, tracker)
	httpReq = httpReq.WithContext(httptrace.WithClientTrace(traceContext, tracker.clientTrace()))
	resp, err := httpTransport.RoundTrip(httpReq)
	if err != nil {
		return nil, "", nil, tracker.snapshot(""), err
	}
	attachLease(resp)
	protocol := resolveUpstreamProtocol(resp.Proto, "")
	return resp, protocol, extractTLSInfo(resp.TLS), tracker.snapshot(protocol), nil
}

func rewindGatewayRequest(req *http.Request) (*http.Request, error) {
	if req == nil {
		return nil, fmt.Errorf("request is nil")
	}
	cloned := req.Clone(req.Context())
	if req.GetBody == nil {
		if req.Body == nil {
			return cloned, nil
		}
		return cloned, nil
	}
	body, err := req.GetBody()
	if err != nil {
		return nil, fmt.Errorf("failed to rewind gateway request body: %w", err)
	}
	cloned.Body = body
	cloned.GetBody = req.GetBody
	return cloned, nil
}

func (g *runtimeGateway) shouldUseHTTP3(req *http.Request) bool {
	if req.URL != nil && http3RequiresTCP(req.URL.Host) {
		return false
	}
	if req.Body != nil && req.GetBody == nil {
		return false
	}
	if req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https") {
		return false
	}
	if strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		return false
	}

	proxy, err := externalProxyForRequest(req)
	return err == nil && proxy == nil
}

func (g *runtimeGateway) resolveExternalUpstreamProxy(req *http.Request) (*url.URL, error) {
	return externalProxyForRequest(req)
}

func upstreamRequestHost(req *http.Request) string {
	if req == nil {
		return ""
	}
	if req.URL != nil {
		if host := req.URL.Hostname(); host != "" {
			return host
		}
		if req.URL.Host != "" {
			return req.URL.Host
		}
	}
	return req.Host
}

func (g *runtimeGateway) dialTCPContext(ctx context.Context, network string, address string) (net.Conn, error) {
	resolved := engineForContext(ctx).ResolveDialAddress(address, trafficPolicyTraceFromContext(ctx))
	tracker := requestTimingTrackerFromContext(ctx)
	if tracker != nil {
		tracker.markConnectStart(time.Now())
	}
	dialCtx, cancel := contextWithDefaultTimeout(ctx, runtimeGatewayDialTimeout)
	defer cancel()
	conn, err := g.dialGuardedTCP(dialCtx, network, resolved.ResolvedAddress)
	if tracker != nil {
		tracker.markConnectDone(time.Now())
	}
	return conn, err
}

func (g *runtimeGateway) dialTLSContext(
	ctx context.Context,
	network string,
	address string,
) (net.Conn, error) {
	resolved := engineForContext(ctx).ResolveDialAddress(address, trafficPolicyTraceFromContext(ctx))
	tracker := requestTimingTrackerFromContext(ctx)
	if tracker != nil {
		tracker.markConnectStart(time.Now())
	}
	dialCtx, cancel := contextWithDefaultTimeout(ctx, runtimeGatewayDialTimeout)
	defer cancel()
	rawConn, err := g.dialGuardedTCP(dialCtx, network, resolved.ResolvedAddress)
	if tracker != nil {
		tracker.markConnectDone(time.Now())
	}
	if err != nil {
		return nil, err
	}

	clientCertificate, err := resolvePublishedClientCertificate(ctx, resolved.ServerName)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         resolved.ServerName,
		NextProtos:         []string{"h2", "http/1.1"},
		InsecureSkipVerify: false,
		MinVersion:         tls.VersionTLS12,
		Certificates:       nonNilCertificates(clientCertificate),
	})
	if tracker != nil {
		tracker.markTLSStart(time.Now())
	}
	if err := tlsConn.HandshakeContext(dialCtx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	if tracker != nil {
		tracker.markTLSDone(time.Now())
	}
	return tlsConn, nil
}

func (g *runtimeGateway) dialQUICContext(
	ctx context.Context,
	address string,
	tlsConfig *tls.Config,
	quicConfig *quic.Config,
) (*quic.Conn, error) {
	resolved := engineForContext(ctx).ResolveDialAddress(address, trafficPolicyTraceFromContext(ctx))
	clonedTLSConfig := tlsConfig.Clone()
	if clonedTLSConfig.ServerName == "" {
		clonedTLSConfig.ServerName = resolved.ServerName
	}
	clientCertificate, err := resolvePublishedClientCertificate(ctx, clonedTLSConfig.ServerName)
	if err != nil {
		return nil, err
	}
	clonedTLSConfig.Certificates = nonNilCertificates(clientCertificate)
	dialCtx, cancel := contextWithDefaultTimeout(ctx, runtimeGatewayDialTimeout)
	defer cancel()
	g.mu.Lock()
	outbound := g.outboundDial
	g.mu.Unlock()
	if outbound != nil {
		return dialProtectedQUIC(dialCtx, outbound, resolved.ResolvedAddress, clonedTLSConfig, quicConfig)
	}
	if deviceCaptureRuntime() {
		return nil, fmt.Errorf("the protected device gateway is unavailable")
	}
	return quic.DialAddr(dialCtx, resolved.ResolvedAddress, clonedTLSConfig, quicConfig)
}

func (g *runtimeGateway) serveTLSConnect(ctx context.Context, conn net.Conn, targetAddress string) error {
	certificate, err := g.currentGatewayCertificate()
	if err != nil {
		return err
	}

	tlsConn := tls.Server(conn, &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		_ = tlsConn.Close()
		return err
	}

	return g.serveHTTPStream(ctx, tlsConn, targetAddress, "https")
}

func (g *runtimeGateway) serveHTTPStream(ctx context.Context, conn net.Conn, targetAddress string, scheme string) error {
	defer conn.Close()

	reader := bufio.NewReader(conn)
	writer := bufio.NewWriter(conn)

	for {
		req, err := http.ReadRequest(reader)
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}

		req = req.WithContext(ctx)
		req = req.WithContext(contextWithPolicy(ctx, policyForGatewayRequest(req)))
		if isWebSocketUpgrade(req.Header) {
			return g.serveWebSocketUpgrade(conn, reader, req, targetAddress, scheme)
		}

		var requestBody []byte
		streaming := shouldStreamGatewayRequest(req)
		if !streaming {
			var readErr error
			requestBody, readErr = readGatewayRequestBody(req)
			if readErr != nil {
				writeGatewayError(writer, readErr)
				return readErr
			}
		}
		trace := newTrafficPolicyTrace()
		if err := applyRequestThrottleWithContext(req.Context(), len(requestBody), trace, targetAddress); err != nil {
			writeGatewayError(writer, err)
			return err
		}

		requestID := requestIDFromHeader(req.Header.Get(forcesniffRequestIDHeader))
		upstreamReq := buildStreamRequest(req, targetAddress, scheme, requestBody)
		if streaming {
			upstreamReq.Body = req.Body
			upstreamReq.GetBody = nil
			upstreamReq.ContentLength = req.ContentLength
		}
		upstreamReq = applyReverseProxyRule(upstreamReq)
		resp, usedProtocol, tlsInfo, timing, roundTripErr := g.roundTrip(upstreamReq, trace)
		if roundTripErr != nil {
			diagnostics := make(http.Header)
			setUpstreamFailureHeader(diagnostics, requestID, roundTripErr)
			if encoded := encodeTimingMetadata(timing); encoded != "" {
				diagnostics.Set(forcesniffUpstreamTimingHeader, encoded)
			}
			writeGatewayError(writer, roundTripErr, diagnostics)
			return roundTripErr
		}
		clearUpstreamFailureHeader(resp.Header)
		clearUpstreamFailureHeader(resp.Trailer)
		filterHTTP3Advertisement(targetAddress, resp.Header)
		if err := rewriteSSEResponseWithContext(req.Context(), resp, requestID); err != nil {
			_ = resp.Body.Close()
			writeGatewayError(writer, err)
			return err
		}
		if err := applyResponseThrottleWithContext(req.Context(), resp, trace, targetAddress); err != nil {
			_ = resp.Body.Close()
			writeGatewayError(writer, err)
			return err
		}

		if usedProtocol != "" {
			resp.Header.Set(forcesniffUpstreamProtocolHeader, usedProtocol)
		}
		if tlsInfo != nil {
			if encoded := encodeTLSInfoMetadata(tlsInfo); encoded != "" {
				resp.Header.Set(forcesniffUpstreamTLSInfoHeader, encoded)
			}
		}
		if timing != nil {
			if encoded := encodeTimingMetadata(timing); encoded != "" {
				resp.Header.Set(forcesniffUpstreamTimingHeader, encoded)
			}
		}
		setResponseTrafficPolicyHeader(resp.Header, trace)

		if err := writeGatewayResponse(writer, resp); err != nil {
			_ = resp.Body.Close()
			return err
		}
		if err := writer.Flush(); err != nil {
			_ = resp.Body.Close()
			return err
		}
		_ = resp.Body.Close()

		if req.Close || resp.Close {
			return nil
		}
	}
}

func waitForHTTPServer(address string) error {
	deadline := time.After(2 * time.Second)
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-deadline:
			return fmt.Errorf("runtime gateway did not listen on %s before timeout", address)
		case <-ticker.C:
			conn, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
			if err == nil {
				_ = conn.Close()
				return nil
			}
		}
	}
}

type gatewayBodyLimitError struct {
	sizeLimit int64
}

func (e gatewayBodyLimitError) Error() string {
	return fmt.Sprintf("runtime gateway request body exceeds %d bytes", e.sizeLimit)
}

func isGatewayBodyLimitError(err error) bool {
	_, ok := err.(gatewayBodyLimitError)
	return ok
}

func shouldStreamGatewayRequest(req *http.Request) bool {
	return inProcessCapture.Load() && req.Body != nil && req.Body != http.NoBody &&
		(req.ContentLength < 0 || req.ContentLength > int64(gatewayBodyLimit()))
}

func readGatewayRequestBody(req *http.Request) ([]byte, error) {
	if req != nil && isStreamingGRPCHeader(req.Header) {
		return nil, nil
	}
	if req == nil || req.Body == nil {
		return nil, nil
	}
	defer req.Body.Close()

	if req.ContentLength > int64(gatewayBodyLimit()) {
		return nil, gatewayBodyLimitError{sizeLimit: int64(gatewayBodyLimit())}
	}

	limitedReader := io.LimitReader(req.Body, int64(gatewayBodyLimit())+1)
	body, err := io.ReadAll(limitedReader)
	if err != nil {
		return nil, fmt.Errorf("failed to read upstream request body: %w", err)
	}
	if len(body) > gatewayBodyLimit() {
		return nil, gatewayBodyLimitError{sizeLimit: int64(gatewayBodyLimit())}
	}
	return body, nil
}

func cloneGatewayRequest(req *http.Request, requestBody []byte) *http.Request {
	cloned := req.Clone(req.Context())
	cloned.RequestURI = ""
	cloned.Body = io.NopCloser(bytes.NewReader(requestBody))
	cloned.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(requestBody)), nil
	}
	cloned.ContentLength = int64(len(requestBody))
	if isStreamingGRPCHeader(req.Header) {
		cloned.Body = req.Body
		cloned.GetBody = nil
		cloned.ContentLength = req.ContentLength
	}
	cloned.Header = req.Header.Clone()
	if req.Host != "" {
		cloned.Host = req.Host
	} else if req.URL != nil {
		cloned.Host = req.URL.Host
	}
	applyDeferredRequestAction(cloned, "runtime gateway action")

	stripGatewayHopByHopHeaders(cloned.Header)
	stripForceSniffRequestHeaders(cloned.Header)

	return cloned
}

func buildStreamRequest(req *http.Request, targetAddress string, scheme string, requestBody []byte) *http.Request {
	sourceURL := &url.URL{}
	if req.URL != nil {
		sourceURL = req.URL
	}
	upstreamURL := cloneURL(sourceURL)
	if !upstreamURL.IsAbs() {
		upstreamURL = &url.URL{
			Scheme:   scheme,
			Host:     targetAddress,
			Path:     sourceURL.Path,
			RawPath:  sourceURL.RawPath,
			RawQuery: sourceURL.RawQuery,
			Fragment: sourceURL.Fragment,
		}
	}

	cloned := req.Clone(req.Context())
	cloned.URL = upstreamURL
	cloned.RequestURI = ""
	if req.Host != "" {
		cloned.Host = req.Host
	} else {
		cloned.Host = targetAddress
	}
	cloned.Body = io.NopCloser(bytes.NewReader(requestBody))
	cloned.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(requestBody)), nil
	}
	cloned.ContentLength = int64(len(requestBody))
	if isStreamingGRPCHeader(req.Header) {
		cloned.Body = req.Body
		cloned.GetBody = nil
		cloned.ContentLength = req.ContentLength
	}
	cloned.Header = req.Header.Clone()
	applyDeferredRequestAction(cloned, "runtime gateway stream action")
	stripGatewayHopByHopHeaders(cloned.Header)
	stripForceSniffRequestHeaders(cloned.Header)
	return cloned
}

func applyDeferredRequestAction(req *http.Request, context string) {
	if req == nil || req.Header == nil {
		return
	}
	actionHeader := req.Header.Get(forcesniffRequestActionHeader)
	if actionHeader == "" {
		return
	}
	req.Header.Del(forcesniffRequestActionHeader)
	var action Action
	if err := json.Unmarshal([]byte(actionHeader), &action); err != nil {
		log.Printf("[PROXY] failed to parse %s: %v", context, err)
		return
	}
	if action.Type == "modify" {
		applyModifyActionToRequest(rawHTTPRequestAdapter{req: req}, action)
	}
}

func stripGatewayHopByHopHeaders(header http.Header) {
	if header == nil {
		return
	}

	teValues := header.Values("Te")
	for _, value := range header.Values("Connection") {
		for _, token := range strings.Split(value, ",") {
			name := strings.TrimSpace(token)
			if name != "" {
				header.Del(name)
			}
		}
	}

	header.Del("Connection")
	header.Del("Keep-Alive")
	header.Del("Proxy-Authenticate")
	header.Del("Proxy-Authorization")
	header.Del("Proxy-Connection")
	header.Del("Te")
	for _, value := range teValues {
		for _, token := range strings.Split(value, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "trailers") {
				header.Add("Te", "trailers")
			}
		}
	}
	header.Del("Trailer")
	header.Del("Transfer-Encoding")
	header.Del("Upgrade")
}

func stripForceSniffRequestHeaders(header http.Header) {
	header.Del(forcesniffTunnelDeviceHeader)
	header.Del(forcesniffRequestIDHeader)
	header.Del(forcesniffRequestActionHeader)
	header.Del(forcesniffTrafficPolicyHeader)
}

func transferBidirectional(left net.Conn, right net.Conn) {
	defer left.Close()
	defer right.Close()

	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(left, right)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(right, left)
		done <- struct{}{}
	}()
	<-done
}

func gatewayDialer() *net.Dialer {
	return &net.Dialer{
		Timeout:   runtimeGatewayDialTimeout,
		KeepAlive: 30 * time.Second,
	}
}

func contextWithDefaultTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Deadline(); ok {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, timeout)
}

func canonicalConnectAddress(host string) string {
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	return net.JoinHostPort(host, "443")
}

func looksLikeTLS(buf []byte) bool {
	return len(buf) >= 3 && buf[0] == 0x16 && buf[1] == 0x03 && buf[2] <= 0x03
}

func dialConnectTarget(ctx context.Context, address string) (net.Conn, error) {
	proxyURL, err := externalProxyForRequest((&http.Request{URL: &url.URL{Host: address}}).WithContext(normalizeContext(ctx)))
	if err != nil {
		return nil, err
	}
	if proxyURL == nil {
		resolvedAddress := engineForContext(ctx).ResolveDialAddress(address, nil).ResolvedAddress
		dialCtx, cancel := contextWithDefaultTimeout(ctx, runtimeGatewayDialTimeout)
		defer cancel()
		return runtimeProxyGateway.dialGuardedTCP(dialCtx, "tcp", resolvedAddress)
	}

	switch strings.ToLower(proxyURL.Scheme) {
	case "socks5", "socks5h", "socks4":
		auth := &xproxy.Auth{}
		if proxyURL.User != nil {
			auth.User = proxyURL.User.Username()
			auth.Password, _ = proxyURL.User.Password()
		}
		dialer, err := xproxy.SOCKS5("tcp", canonicalProxyAddress(proxyURL), auth, guardedProxyDialer{})
		if err != nil {
			return nil, err
		}
		if contextDialer, ok := dialer.(interface {
			DialContext(context.Context, string, string) (net.Conn, error)
		}); ok {
			return contextDialer.DialContext(ctx, "tcp", address)
		}
		return dialer.Dial("tcp", address)
	default:
		return dialHTTPProxyTarget(ctx, proxyURL, address)
	}
}

func dialHTTPProxyTarget(ctx context.Context, proxyURL *url.URL, address string) (net.Conn, error) {
	proxyAddress := canonicalProxyAddress(proxyURL)
	dialCtx, cancel := contextWithDefaultTimeout(ctx, runtimeGatewayDialTimeout)
	defer cancel()
	conn, err := runtimeProxyGateway.dialGuardedTCP(dialCtx, "tcp", proxyAddress)
	if err != nil {
		return nil, err
	}

	if strings.EqualFold(proxyURL.Scheme, "https") {
		tlsConn := tls.Client(conn, &tls.Config{
			ServerName:         proxyURL.Hostname(),
			InsecureSkipVerify: false,
			MinVersion:         tls.VersionTLS12,
		})
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = tlsConn
	}

	connectReq := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: address},
		Host:   address,
		Header: make(http.Header),
	}
	if proxyURL.User != nil {
		connectReq.Header.Set(
			"Proxy-Authorization",
			"Basic "+base64.StdEncoding.EncodeToString([]byte(proxyBasicAuthCredential(proxyURL.User))),
		)
	}

	if err := connectReq.Write(conn); err != nil {
		_ = conn.Close()
		return nil, err
	}

	responseReader := bufio.NewReader(conn)
	response, err := http.ReadResponse(responseReader, connectReq)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		if response.Body != nil {
			_ = response.Body.Close()
		}
		_ = conn.Close()
		return nil, fmt.Errorf("upstream proxy connect failed: %s", response.Status)
	}
	return &bufferedConn{Conn: conn, reader: responseReader}, nil
}

func canonicalProxyAddress(proxyURL *url.URL) string {
	if proxyURL == nil {
		return ""
	}
	if _, _, err := net.SplitHostPort(proxyURL.Host); err == nil {
		return proxyURL.Host
	}
	host := proxyURL.Hostname()
	if host == "" {
		host = proxyURL.Host
	}
	port := proxyURL.Port()
	if port == "" {
		switch strings.ToLower(proxyURL.Scheme) {
		case "https":
			port = "443"
		case "socks4", "socks5", "socks5h":
			port = "1080"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(host, port)
}

func proxyBasicAuthCredential(user *url.Userinfo) string {
	if user == nil {
		return ""
	}
	password, _ := user.Password()
	return user.Username() + ":" + password
}

func copyHeader(dst http.Header, src http.Header) {
	for key, values := range src {
		for _, value := range values {
			dst.Add(key, value)
		}
	}
}

func resolveUpstreamProtocol(proto string, fallback string) string {
	if strings.TrimSpace(proto) != "" {
		return proto
	}
	return fallback
}

func writeGatewayError(writer *bufio.Writer, err error, extraHeaders ...http.Header) {
	statusCode := http.StatusBadGateway
	if isGatewayBodyLimitError(err) {
		statusCode = http.StatusRequestEntityTooLarge
	}
	response := &http.Response{
		StatusCode: statusCode,
		Status:     fmt.Sprintf("%d %s", statusCode, http.StatusText(statusCode)),
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header: http.Header{
			"Content-Type": []string{"text/plain; charset=utf-8"},
			"Connection":   []string{"close"},
		},
		Body: io.NopCloser(strings.NewReader(err.Error())),
	}
	for _, headers := range extraHeaders {
		copyHeader(response.Header, headers)
	}
	_ = response.Write(writer)
	_ = writer.Flush()
}

func writeGatewayResponse(writer *bufio.Writer, resp *http.Response) error {
	wireResponse := *resp
	wireResponse.Proto = "HTTP/1.1"
	wireResponse.ProtoMajor = 1
	wireResponse.ProtoMinor = 1
	if len(wireResponse.Trailer) > 0 {
		wireResponse.ContentLength = -1
		wireResponse.TransferEncoding = []string{"chunked"}
		wireResponse.Header = resp.Header.Clone()
		wireResponse.Header.Del("Content-Length")
	}
	return wireResponse.Write(gatewayFlushWriter{writer})
}

type gatewayFlushWriter struct{ writer *bufio.Writer }

func (f gatewayFlushWriter) Write(data []byte) (int, error) {
	n, err := f.writer.Write(data)
	if err == nil {
		err = f.writer.Flush()
	}
	return n, err
}

func generateRuntimeGatewayCertificate() (tls.Certificate, error) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, err
	}

	serialNumber, err := rand.Int(rand.Reader, big.NewInt(0).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}

	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   "ForceSniff Runtime Gateway",
			Organization: []string{"ForceSniff"},
		},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
	}

	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return tls.Certificate{}, err
	}

	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER})
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)})
	return tls.X509KeyPair(certificatePEM, privateKeyPEM)
}

func encodeTLSInfoMetadata(info *TLSInfo) string {
	if info == nil {
		return ""
	}
	payload, err := json.Marshal(info)
	if err != nil {
		log.Printf("[PROXY] failed to encode upstream TLS metadata: %v", err)
		return ""
	}
	return base64.StdEncoding.EncodeToString(payload)
}

func encodeTimingMetadata(timing *RequestTiming) string {
	if timing == nil {
		return ""
	}
	payload, err := json.Marshal(timing)
	if err != nil {
		log.Printf("[PROXY] failed to encode upstream timing metadata: %v", err)
		return ""
	}
	return base64.StdEncoding.EncodeToString(payload)
}

func decodeTLSInfoMetadata(value string) *TLSInfo {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return nil
	}
	payload, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		log.Printf("[PROXY] failed to decode upstream TLS metadata: %v", err)
		return nil
	}
	var info TLSInfo
	if err := json.Unmarshal(payload, &info); err != nil {
		log.Printf("[PROXY] failed to parse upstream TLS metadata: %v", err)
		return nil
	}
	return &info
}

func decodeTimingMetadata(value string) *RequestTiming {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return nil
	}
	payload, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		log.Printf("[PROXY] failed to decode upstream timing metadata: %v", err)
		return nil
	}
	var timing RequestTiming
	if err := json.Unmarshal(payload, &timing); err != nil {
		log.Printf("[PROXY] failed to parse upstream timing metadata: %v", err)
		return nil
	}
	return &timing
}

func popResponseMetadata(resp *mitmproxy.Response) (string, *TLSInfo, *TrafficPolicyExecutionResult, *RequestTiming) {
	if resp == nil || resp.Header == nil {
		return "", nil, nil, nil
	}

	protocol := strings.TrimSpace(resp.Header.Get(forcesniffUpstreamProtocolHeader))
	tlsInfo := decodeTLSInfoMetadata(resp.Header.Get(forcesniffUpstreamTLSInfoHeader))
	timing := decodeTimingMetadata(resp.Header.Get(forcesniffUpstreamTimingHeader))
	trafficPolicy := popTrafficPolicyHeader(resp.Header)
	resp.Header.Del(forcesniffUpstreamProtocolHeader)
	resp.Header.Del(forcesniffUpstreamTLSInfoHeader)
	resp.Header.Del(forcesniffUpstreamTimingHeader)
	return protocol, tlsInfo, trafficPolicy, timing
}

type bufferedConn struct {
	net.Conn
	reader io.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}
