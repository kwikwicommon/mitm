package mitm

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const http3ProtocolLabel = "HTTP/3"

type http3Runtime struct {
	mu          sync.Mutex
	server      *http3.Server
	conn        net.PacketConn
	connections map[*quic.Conn]string
	consumer    *runtimeEventConsumer
}

var (
	http3State   http3Runtime
	http3Client  = &http.Client{}
	http3MaxBody = int64(8 << 20)
)

func http3ShouldListen(enhanced bool, explicit *bool) bool {
	if explicit != nil {
		return *explicit
	}
	return enhanced
}

// A QUIC connection may migrate without changing its connection ID. Never
// authorize subsequent streams using the address cached at handshake time.
type inboundQUICKey struct{}

func inboundQUICConfig() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout: 10 * time.Second,
		MaxIdleTimeout:       30 * time.Second,
		MaxIncomingStreams:   100,
		Allow0RTT:            false,
	}
}

func closeUnauthorizedQUICClients() {
	http3State.mu.Lock()
	var rejected []*quic.Conn
	for conn := range http3State.connections {
		if !clientAllowed(conn.RemoteAddr().String()) {
			rejected = append(rejected, conn)
		}
	}
	http3State.mu.Unlock()
	for _, conn := range rejected {
		_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeRequestRejected), "Client no longer authorized")
	}
}

func startHTTP3(port int) error {
	return startHTTP3ForConsumer(port, captureRuntimeEventConsumer())
}

func startHTTP3ForConsumer(port int, consumer *runtimeEventConsumer) error {
	if port <= 0 || port > 65535 {
		return fmt.Errorf("http3 port %d is outside the valid range", port)
	}
	if !CaptureCertificateAvailable() {
		return certificateFailure("certificate_unavailable", "HTTP/3 requires an active ForceSniff capture certificate.")
	}
	tlsConfig := newHTTP3TLSConfig(captureCA{}.GetCert)

	http3State.mu.Lock()
	defer http3State.mu.Unlock()
	if http3State.server != nil {
		return nil
	}
	address := listenAddress(port)
	packetConn, err := net.ListenPacket("udp", address)
	if err != nil {
		return fmt.Errorf("http3 udp listen %s: %w", address, err)
	}
	connections := make(map[*quic.Conn]string)
	server := &http3.Server{
		Addr:           address,
		TLSConfig:      tlsConfig,
		QUICConfig:     inboundQUICConfig(),
		MaxHeaderBytes: 32 << 10,
		Handler:     bindHTTP3Handler(consumer),
		ConnContext: trackHTTP3Connection,
	}
	http3State.server = server
	http3State.conn = packetConn
	http3State.connections = connections
	http3State.consumer = consumer
	cleanup := func() {
		http3State.mu.Lock()
		exited := http3State.server == server
		if exited {
			http3State.server = nil
			http3State.conn = nil
			http3State.connections = nil
			http3State.consumer = nil
		}
		http3State.mu.Unlock()
		if exited {
			stopMobileHTTP3Sources(server)
			_ = packetConn.Close()
		}
	}
	safeGo("http3-listener", func() {
		defer cleanup()
		if err := server.Serve(packetConn); err != nil && !isHTTP3Closed(err) {
			log.Printf("[PROXY] HTTP/3 server stopped: %v", err)
		}
	}, nil)
	log.Printf("[PROXY] HTTP/3 MITM listening on udp %s", address)
	return nil
}

func trackHTTP3Connection(ctx context.Context, connection *quic.Conn) context.Context {
	name := connection.ConnectionState().TLS.ServerName
	http3State.mu.Lock()
	connections := http3State.connections
	if connections != nil {
		connections[connection] = name
	}
	http3State.mu.Unlock()
	context.AfterFunc(connection.Context(), guardedWorker("http3-release", func() {
		http3State.mu.Lock()
		delete(connections, connection)
		http3State.mu.Unlock()
	}, nil))
	if http3RequiresTCP(name) {
		_ = connection.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeRequestRejected), "This domain requires HTTP over TCP.")
	}
	if !clientAllowed(connection.RemoteAddr().String()) {
		_ = connection.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeRequestRejected), "Unauthorized client")
	}
	return context.WithValue(ctx, inboundQUICKey{}, connection)
}

func newHTTP3TLSConfig(getCertificate func(string) (*tls.Certificate, error)) *tls.Config {
	return http3.ConfigureTLSConfig(&tls.Config{
		MinVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := strings.TrimSpace(hello.ServerName)
			if http3RequiresTCP(name) {
				return nil, fmt.Errorf("HTTP/3 is disabled for %s; use HTTP over TCP", name)
			}
			if name == "" {
				name = "localhost"
			}
			return getCertificate(name)
		},
	})
}

func stopHTTP3() {
	http3State.mu.Lock()
	server := http3State.server
	conn := http3State.conn
	http3State.server = nil
	http3State.conn = nil
	http3State.connections = nil
	http3State.consumer = nil
	http3State.mu.Unlock()
	stopMobileHTTP3Sources(server)
	if server != nil {
		_ = server.Close()
	}
	if conn != nil {
		_ = conn.Close()
	}
}

func isHTTP3Closed(err error) bool {
	if err == nil {
		return false
	}
	text := err.Error()
	return strings.Contains(text, "use of closed") || strings.Contains(text, "server closed") || strings.Contains(text, "quic: server closed")
}

func bindHTTP3Handler(consumer *runtimeEventConsumer) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleHTTP3ForConsumer(consumer, w, r)
	})
}

func handleHTTP3(w http.ResponseWriter, r *http.Request) {
	handleHTTP3ForConsumer(runtimeEventConsumerFromContext(r.Context()), w, r)
}

func handleHTTP3ForConsumer(consumer *runtimeEventConsumer, w http.ResponseWriter, r *http.Request) {
	if connection, ok := r.Context().Value(inboundQUICKey{}).(*quic.Conn); ok {
		peer := connection.RemoteAddr().String()
		if !clientAllowed(peer) {
			_ = connection.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeRequestRejected), "Unauthorized path")
			return
		}
		r.RemoteAddr = peer
	}
	if http3RequiresTCP(r.Host) {
		http.Error(w, "This domain requires HTTP/2 or HTTP/1.1 over TCP.", http.StatusMisdirectedRequest)
		return
	}
	started := time.Now()
	program := activePolicy.Load()
	ctx := withRuntimeEventConsumer(r.Context(), consumer)
	r = r.WithContext(contextWithPolicy(ctx, program))
	reqID := nextNativeEventID()
	gatewayRule := gatewayRuleWithPolicy(r.Context(), r.Host)
	if gatewayRule.Action == "block" {
		http.Error(w, "Request blocked by ForceSniff Gateway", http.StatusForbidden)
		return
	}
	if gatewayRule.Action == "silent" {
		reqID = 0
	}
	if program != nil && reqID != 0 {
		policyByRequest.Store(reqID, program)
		defer policyByRequest.Delete(reqID)
	}
	requestProvenance := clientRequestSourceProvenance(r, http3ProtocolLabel, 3, nil, w)
	if inProcessCapture.Load() {
		if requestProvenance == nil {
			requestProvenance = make(map[string]any)
		}
		requestProvenance["captureSource"] = "mobileStandalone"
	}
	if device, ok := r.Context().Value(mobileHTTP3DeviceKey{}).(string); ok {
		if requestProvenance == nil {
			requestProvenance = make(map[string]any)
		}
		requestProvenance["captureSource"] = "mobileIpTunnel"
		requestProvenance["deviceId"] = device
	}
	path, rawQuery := "", ""
	if r.URL != nil {
		path, rawQuery = r.URL.Path, r.URL.RawQuery
	}
	// Keep a replayable prefix only for editable bodies. Oversized and
	// unknown-length desktop uploads must reach the origin without disk staging.
	var source io.Reader = r.Body
	editLimit := http3MaxBody
	const mobileHTTP3UploadLimit = 2 << 20
	standalone := inProcessCapture.Load()
	if standalone {
		editLimit = mobileBodyPreviewBytes
	}
	streamUpload := !standalone && r.Body != nil && r.Body != http.NoBody &&
		(r.ContentLength < 0 || r.ContentLength > editLimit || isStreamingGRPCHeader(r.Header))
	var requestCapture *grpcIncrementalCapture
	if reqID != 0 && consumer.available() && isStreamingGRPCHeader(r.Header) {
		service, method := parseGRPCPath(path)
		emitGRPCMetadata(consumer, reqID, webSocketDirectionClientToServer, r.Header, 0, service, method, false)
		requestCapture = &grpcIncrementalCapture{
			consumer:  consumer,
			requestID: reqID,
			direction: webSocketDirectionClientToServer,
			service:   service,
			method:    method,
			encoding:  r.Header.Get("grpc-encoding"),
		}
	}
	requestSize := r.ContentLength
	var body []byte
	var forwardBody io.Reader
	if !streamUpload {
		if requestCapture != nil {
			source = &grpcStreamReader{source: source, capture: requestCapture}
		}
		limit := editLimit
		if standalone {
			limit = mobileHTTP3UploadLimit
		}
		content, err := io.ReadAll(io.LimitReader(source, limit+1))
		_ = r.Body.Close()
		if err != nil {
			writeHTTP3Response(consumer, w, reqID, started, http.StatusBadRequest, http.Header{}, []byte("Failed to read HTTP/3 request body: "+err.Error()), http3ProtocolLabel, requestProvenance)
			return
		}
		if int64(len(content)) > limit {
			writeHTTP3Response(consumer, w, reqID, started, http.StatusRequestEntityTooLarge, http.Header{},
				[]byte("HTTP/3 request body exceeds the declared limit"), http3ProtocolLabel, requestProvenance)
			return
		}
		requestSize = int64(len(content))
		body = content[:min(requestSize, editLimit)]
		forwardBody = bytes.NewReader(content)
	}
	host := r.Host
	if host == "" && r.URL != nil {
		host = r.URL.Host
	}
	targetURL := absoluteHTTP3URL(r, host)
	headerEntries := headersToEntries(r.Header)
	bodyBase64, bodySize, bodyTruncated := consumer.preview(body, requestSize)
	clientAddress, clientPort := splitHostPortLoose(r.RemoteAddr)
	requestData := RequestData{
		RequestStreaming: streamUpload,
		RequestBodyReadOnly: streamUpload,
		ID:               reqID,
		Method:           r.Method,
		URL:              targetURL,
		HeaderEntries:    headerEntries,
		BodyBase64:       bodyBase64,
		BodySize:         bodySize,
		BodyTruncated:    bodyTruncated,
		ContentEncoding:  r.Header.Get("Content-Encoding"),
		Timestamp:        started,
		Host:             host,
		Path:             path,
		Query:            rawQuery,
		Protocol:         "https",
		ProtocolVersion:  http3ProtocolLabel,
		ClientAddress:    clientAddress,
		ClientPort:       clientPort,
		SourceProvenance: requestProvenance,
	}
	if requestCapture == nil {
		emitGRPCRequestStreamEvents(consumer, reqID, r.Header, path, body)
	}

	action := Action{Type: "continue"}
	var policyInput policyRequestSnapshot
	if program != nil && reqID != 0 {
		if program.requestRules || program.responseRules {
			policyInput = requestPolicyView(requestData, body)
		}
		action = evaluatePublishedRequest(r.Context(), program, requestData, policyInput, gatewayRule, body)
	} else if reqID != 0 && consumer.available() {
		encoded, err := jsonMarshal(requestData)
		if err == nil {
			if isRequestInterceptionEnabled() {
				ch := make(chan Action, 1)
				if consumer.registerPendingAction(reqID, ch) {
					if consumer.dispatchBody(reqID, "request", encoded, body) {
						action = waitForPendingActionWithContext(r.Context(), reqID, ch, "http3 request", pendingActionTimeout)
					} else {
						pendingRequests.CompareAndDelete(reqID, ch)
					}
				}
			} else {
				consumer.dispatchBody(reqID, "request_observe", encoded, body)
			}
		}
	}

	if streamUpload {
		preview := &http3BodyPreview{limit: int64(capturePreviewLimit())}
		final := requestData
		final.RequestStreaming = false
		if program != nil {
			final.PolicyRevision = program.Revision
		}
		reader := &grpcStreamReader{source: r.Body, capture: requestCapture, preview: preview, onDone: func(n int64, readErr error) {
			if reqID == 0 || !consumer.available() {
				return
			}
			final.BodyBase64, final.BodySize, final.BodyTruncated = consumer.preview(preview.body, n)
			final.BodyTruncated = final.BodyTruncated || (readErr != nil && n != r.ContentLength) || r.ContentLength > n
			emitNativePolicyEventForConsumer(consumer, reqID, "request_observe", final, preview.body)
		}}
		defer reader.finish(io.ErrUnexpectedEOF)
		forwardBody = reader
		if action.Type == "modify" && (hasActionBody(action) || len(selectBodyOps(action.BodyOps, "request")) != 0) {
			writeHTTP3Response(consumer, w, reqID, started, http.StatusNotImplemented, http.Header{},
				[]byte("Streaming request bodies are read-only"), http3ProtocolLabel, requestProvenance)
			return
		}
	}
	switch action.Type {
	case "drop":
		writeHTTP3Response(consumer, w, reqID, started, http.StatusForbidden, http.Header{"Content-Type": []string{"text/plain"}}, []byte("Request dropped by ForceSniff"), "HTTP/3", requestProvenance)
		return
	case "mock":
		mock := buildMockResponseWithContext(r.Context(), action)
		writeHTTP3Response(consumer, w, reqID, started, mock.StatusCode, mock.Header, mock.Body, http3ProtocolLabel, requestProvenance)
		return
	case "modify":
		if action.Method != "" {
			r.Method = action.Method
		}
		if action.URL != "" {
			targetURL = action.URL
		}
		if len(action.Headers) > 0 || len(action.RemoveHeaders) > 0 {
			applyActionHeaders(r.Header, action.Headers)
			removeActionHeaders(r.Header, action.RemoveHeaders)
		}
		applyActionHeaderValues(r.Header, action.HeaderValues)
		if hasActionBody(action) {
			body = resolveActionBody(action)
			forwardBody = bytes.NewReader(body)
			requestSize = int64(len(body))
		}
		if requestOps := selectBodyOps(action.BodyOps, "request"); len(requestOps) > 0 {
			if requestSize > editLimit {
				writeHTTP3Response(consumer, w, reqID, started, http.StatusRequestEntityTooLarge, http.Header{}, []byte("HTTP/3 request body exceeds the interception edit limit"), http3ProtocolLabel, requestProvenance)
				return
			}
			body = applyBodyOps(body, requestOps)
			forwardBody = bytes.NewReader(body)
			requestSize = int64(len(body))
			if r.Header == nil {
				r.Header = make(http.Header)
			}
			r.Header.Set("Content-Length", strconv.Itoa(len(body)))
		}
	}

	upstreamReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, forwardBody)
	if err != nil {
		writeHTTP3Response(consumer, w, reqID, started, http.StatusBadGateway, http.Header{"Content-Type": []string{"text/plain"}}, []byte(err.Error()), http3ProtocolLabel, requestProvenance)
		return
	}
	upstreamReq.ContentLength = requestSize
	copyForwardHeaders(upstreamReq.Header, r.Header)
	upstreamReq.Trailer = r.Trailer.Clone()
	var upstreamResp *http.Response
	var upstreamTiming *RequestTiming
	var upstreamErr error
	if program != nil || inProcessCapture.Load() {
		if reqID != 0 {
			upstreamReq = applyReverseProxyRule(upstreamReq)
		}
		if _, _, availableErr := runtimeProxyGateway.currentTransports(); availableErr == nil {
			trace := newTrafficPolicyTrace()
			if reqID != 0 {
				err = applyRequestThrottleWithContext(r.Context(), int(max(0, requestSize)), trace, host)
			}
			if err == nil {
				upstreamResp, _, _, upstreamTiming, err = runtimeProxyGateway.roundTrip(upstreamReq, trace)
				upstreamErr = err
			}
			if err == nil && reqID != 0 {
				err = applyResponseThrottleWithContext(r.Context(), upstreamResp, trace, host)
			}
		} else {
			upstreamResp, err = http3Client.Do(upstreamReq)
			upstreamErr = err
		}
	} else {
		upstreamResp, err = http3Client.Do(upstreamReq)
		upstreamErr = err
	}
	if err != nil {
		if upstreamResp != nil {
			_ = upstreamResp.Body.Close()
		}
		provenance := requestProvenance
		if upstreamErr != nil {
			failure := classifyUpstreamFailure(upstreamErr)
			provenance = mergeSourceProvenance(requestProvenance, map[string]any{
				"transportFailure": failure, "transportFailureTiming": upstreamTiming,
			})
		}
		writeHTTP3Response(consumer, w, reqID, started, http.StatusBadGateway, http.Header{"Content-Type": []string{"text/plain"}}, []byte(err.Error()), http3ProtocolLabel, provenance)
		return
	}
	defer upstreamResp.Body.Close()
	clearUpstreamFailureHeader(upstreamResp.Header)
	clearUpstreamFailureHeader(upstreamResp.Trailer)
	filterHTTP3Advertisement(host, upstreamResp.Header)
	responseCapture := observeHTTP3GRPCResponse(consumer, reqID, path, upstreamResp)
	if responseCapture != nil {
		defer responseCapture.finish()
	}
	if http3ResponseBodyOpsAllowed(upstreamResp, action.BodyOps) {
		respBody, readErr := io.ReadAll(io.LimitReader(upstreamResp.Body, editLimit+1))
		if readErr != nil || int64(len(respBody)) > editLimit {
			message := "HTTP/3 response body exceeds the interception edit limit"
			if readErr != nil {
				message = "Failed to read HTTP/3 response body: " + readErr.Error()
			}
			writeHTTP3Response(consumer, w, reqID, started, http.StatusBadGateway, http.Header{}, []byte(message), http3ProtocolLabel, requestProvenance)
			return
		}
		if upstreamResp.Header == nil {
			upstreamResp.Header = make(http.Header)
		}
		respBody = applyResponseBodyOps(respBody, upstreamResp.Header, action.BodyOps)
		upstreamResp.Body = io.NopCloser(bytes.NewReader(respBody))
		upstreamResp.ContentLength = int64(len(respBody))
		upstreamResp.Header.Del("Content-Length")
	}
	var event http3PolicyEvent
	if program != nil && reqID != 0 {
		event.data, err = preparePublishedHTTP3Response(upstreamReq, reqID, policyInput, upstreamResp, program)
		if err != nil {
			writeHTTP3Response(consumer, w, reqID, started, http.StatusBadGateway, http.Header{}, []byte(err.Error()), http3ProtocolLabel, requestProvenance)
			return
		}
		if event.data.PolicyReport == nil && program.responseRules {
			event.observe = func(response ResponseData, preview []byte) policyEventMetadata {
				return observePublishedHTTP3Response(program, policyInput, response, preview)
			}
		}
	}
	if reqID != 0 {
		if err := rewriteSSEResponseWithContext(r.Context(), upstreamResp, reqID); err != nil {
			writeHTTP3Response(consumer, w, reqID, started, http.StatusBadGateway, http.Header{}, []byte(err.Error()), http3ProtocolLabel, requestProvenance)
			return
		}
	}
	defer upstreamResp.Body.Close()
	streamHTTP3ResponseForConsumer(consumer, w, reqID, started, upstreamResp, requestProvenance, http3ResponseStreamOptions{
		policy:      event,
		grpcCapture: responseCapture,
	})
}

func observeHTTP3GRPCResponse(consumer *runtimeEventConsumer, requestID int64, path string, resp *http.Response) *grpcIncrementalCapture {
	if requestID == 0 || !consumer.available() || !isStreamingGRPCHeader(resp.Header) {
		return nil
	}
	service, method := parseGRPCPath(path)
	status := resp.StatusCode
	emitGRPCMetadata(consumer, requestID, webSocketDirectionServerToClient, resp.Header, status, service, method, false)
	capture := &grpcIncrementalCapture{
		consumer:  consumer,
		requestID: requestID,
		direction: webSocketDirectionServerToClient,
		service:   service,
		method:    method,
		encoding:  resp.Header.Get("grpc-encoding"),
	}
	initialHeader := resp.Header
	resp.Body = &grpcStreamReader{
		source:  resp.Body,
		capture: capture,
		onDone: func(_ int64, err error) {
			if err != nil {
				return
			}
			trailers := resp.Trailer.Clone()
			if len(trailers) == 0 {
				trailers = make(http.Header)
			}
			for _, name := range []string{"grpc-status", "grpc-message", "grpc-status-details-bin"} {
				if len(trailers.Values(name)) == 0 {
					for _, value := range initialHeader.Values(name) {
						trailers.Add(name, value)
					}
				}
			}
			if len(trailers) != 0 {
				emitGRPCMetadata(consumer, requestID, "trailer", trailers, status, service, method, true)
			}
		},
	}
	return capture
}

func writeHTTP3Response(consumer *runtimeEventConsumer, w http.ResponseWriter, requestID int64, started time.Time, status int, header http.Header, body []byte, protocol string, requestProvenance map[string]any) {
	for name, values := range header {
		if strings.EqualFold(name, "Content-Length") || strings.EqualFold(name, "Transfer-Encoding") {
			continue
		}
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
	emitGRPCResponseStreamEvents(consumer, requestID, status, header, body)
	emitHTTP3Response(consumer, requestID, started, status, header, body, int64(len(body)), false, protocol, nil, requestProvenance, http3PolicyEvent{})
}

func emitHTTP3Response(consumer *runtimeEventConsumer, requestID int64, started time.Time, status int, header http.Header, body []byte, total int64, incomplete bool, protocol string, upstreamTLS *tls.ConnectionState, requestProvenance map[string]any, event http3PolicyEvent) {
	if requestID == 0 {
		return
	}
	bodyBase64, bodySize, bodyTruncated := consumer.preview(body, total)
	completed := time.Now()
	tlsInfo := extractTLSInfo(upstreamTLS)
	if tlsInfo == nil {
		tlsInfo = &TLSInfo{Protocol: "TLS 1.3"}
	}
	responseData := ResponseData{
		RequestID:       requestID,
		StatusCode:      status,
		HeaderEntries:   headersToEntries(header),
		BodyBase64:      bodyBase64,
		BodySize:        bodySize,
		BodyTruncated:   bodyTruncated || incomplete,
		ContentEncoding: header.Get("Content-Encoding"),
		IsSSE:           isSSEResponse(header),
		Duration:        completed.Sub(started).Milliseconds(),
		ProtocolVersion: protocol,
		TLSInfo:          tlsInfo,
		Timestamp:        completed,
		SourceProvenance: responseSourceProvenance(requestProvenance, status),
	}
	if failure, ok := requestProvenance["transportFailure"].(upstreamFailureEvidence); ok {
		responseData.SourceProvenance = attachUpstreamFailure(responseData.SourceProvenance, &failure)
		if timing, ok := requestProvenance["transportFailureTiming"].(*RequestTiming); ok {
			responseData.Timing = completeResponseTiming(timing, responseData.Duration, completed, protocol)
		}
	}
	messageType := "response"
	if program := policyForRequest(requestID); program != nil {
		responseData.PolicyRevision = program.Revision
		messageType = "response_final"
		responseData.policyEventMetadata = event.data
		if event.observe != nil {
			responseData.policyEventMetadata = event.observe(responseData, body)
		}
	}
	responseData.streamBody = event.streamBody
	emitNativePolicyEventForConsumer(consumer, requestID, messageType, responseData, body)
}

// http3BodyPreview accepts every byte while retaining only a bounded prefix.
type http3BodyPreview struct {
	body  []byte
	limit int64
}

func (p *http3BodyPreview) Write(data []byte) (int, error) {
	remaining := p.limit - int64(len(p.body))
	if remaining > int64(len(data)) {
		remaining = int64(len(data))
	}
	if remaining > 0 {
		p.body = append(p.body, data[:remaining]...)
	}
	return len(data), nil
}

type http3FlushWriter struct{ writer http.ResponseWriter }

func (f http3FlushWriter) Write(data []byte) (int, error) {
	n, err := f.writer.Write(data)
	if err == nil {
		if flusher, ok := f.writer.(http.Flusher); ok {
			flusher.Flush()
		}
	}
	return n, err
}

type http3ResponseStreamOptions struct {
	policy      http3PolicyEvent
	grpcCapture *grpcIncrementalCapture
}

func streamHTTP3Response(w http.ResponseWriter, requestID int64, started time.Time, resp *http.Response, provenance map[string]any) {
	streamHTTP3ResponseForConsumer(captureRuntimeEventConsumer(), w, requestID, started, resp, provenance, http3ResponseStreamOptions{})
}

func streamHTTP3ResponseForConsumer(consumer *runtimeEventConsumer, w http.ResponseWriter, requestID int64, started time.Time, resp *http.Response, provenance map[string]any, option http3ResponseStreamOptions) {
	if option.grpcCapture == nil {
		option.grpcCapture = observeHTTP3GRPCResponse(consumer, requestID, "", resp)
	}
	for name, values := range resp.Header {
		if strings.EqualFold(name, "Transfer-Encoding") || strings.EqualFold(name, "Trailer") {
			continue
		}
		w.Header()[name] = append([]string(nil), values...)
	}
	for name := range resp.Trailer {
		w.Header().Add("Trailer", name)
	}
	w.WriteHeader(resp.StatusCode)
	collector := newStreamingBodyCapture(consumer, resp.ContentLength)
	defer collector.release()
	if requestID == 0 || option.grpcCapture != nil || isSSEResponse(resp.Header) {
		collector.allowed = false
	}
	total, err := io.Copy(io.MultiWriter(http3FlushWriter{w}, collector), resp.Body)
	preview := &collector.preview
	option.policy.streamBody = collector.complete(err)
	if option.grpcCapture != nil {
		option.grpcCapture.finish()
	}
	for name, values := range resp.Trailer {
		w.Header()[name] = append([]string(nil), values...)
	}
	capturedHeader := resp.Header.Clone()
	for name, values := range resp.Trailer {
		capturedHeader[name] = append([]string(nil), values...)
	}
	if option.grpcCapture == nil {
		emitGRPCResponseStreamEvents(consumer, requestID, resp.StatusCode, capturedHeader, preview.body)
	}
	emitHTTP3Response(consumer, requestID, started, resp.StatusCode, capturedHeader, preview.body, total, err != nil, http3ProtocolLabel, resp.TLS, provenance, option.policy)
	if err != nil {
		debugProxy("[PROXY] HTTP/3 response stream failed: %v", err)
		// Abort the HTTP stream rather than completing a partial body successfully.
		panic(http.ErrAbortHandler)
	}
}

func absoluteHTTP3URL(r *http.Request, host string) string {
	if r.URL != nil && r.URL.IsAbs() {
		return r.URL.String()
	}
	path := "/"
	if r.URL != nil {
		path = r.URL.RequestURI()
		if path == "" {
			path = "/"
		}
	}
	if host == "" {
		host = "unknown.invalid"
	}
	return "https://" + host + path
}

func http3ResponseBodyOpsAllowed(resp *http.Response, ops []BodyOp) bool {
	if resp == nil || len(selectBodyOps(ops, "response")) == 0 {
		return false
	}
	if resp.StatusCode == http.StatusSwitchingProtocols || isSSEResponse(resp.Header) {
		return false
	}
	return true
}

func copyForwardHeaders(dst, src http.Header) {
	for name, values := range src {
		if strings.EqualFold(name, "Content-Length") {
			continue
		}
		for _, value := range values {
			dst.Add(name, value)
		}
	}
}

func splitHostPortLoose(address string) (string, int) {
	host, portText, err := net.SplitHostPort(address)
	if err != nil {
		return address, 0
	}
	port, _ := strconv.Atoi(portText)
	return host, port
}

func jsonMarshal(value any) (string, error) {
	encoded, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}
