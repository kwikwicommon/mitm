package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go/http3"
)

const http3ProtocolLabel = "HTTP/3"

type http3Runtime struct {
	mu     sync.Mutex
	server *http3.Server
	conn   net.PacketConn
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

func startHTTP3(port int) error {
	if port <= 0 || port > 65535 {
		return fmt.Errorf("http3 port %d is outside the valid range", port)
	}
	certPath, keyPath := currentCACertificatePath()
	if certPath == "" || keyPath == "" {
		return fmt.Errorf("HTTP/3 MITM requires the ForceSniff CA certificate paths")
	}
	ca, err := NewForceSniffCA(certPath, keyPath)
	if err != nil {
		return fmt.Errorf("HTTP/3 MITM CA: %w", err)
	}
	tlsConfig := http3.ConfigureTLSConfig(&tls.Config{
		MinVersion: tls.VersionTLS13,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			name := strings.TrimSpace(hello.ServerName)
			if name == "" {
				name = "localhost"
			}
			return ca.GetCert(name)
		},
	})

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
	server := &http3.Server{
		Addr:      address,
		TLSConfig: tlsConfig,
		Handler:   http.HandlerFunc(handleHTTP3),
	}
	http3State.server = server
	http3State.conn = packetConn
	go func() {
		if err := server.Serve(packetConn); err != nil && !isHTTP3Closed(err) {
			log.Printf("[PROXY] HTTP/3 server stopped: %v", err)
		}
	}()
	log.Printf("[PROXY] HTTP/3 MITM listening on udp %s", address)
	return nil
}

func stopHTTP3() {
	http3State.mu.Lock()
	server := http3State.server
	conn := http3State.conn
	http3State.server = nil
	http3State.conn = nil
	http3State.mu.Unlock()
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

func handleHTTP3(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	reqID := nextNativeEventID()
	requestProvenance := clientRequestSourceProvenance(r, http3ProtocolLabel, 3, nil, w)
	// Keep forwarding storage separate from the bounded interception preview.
	requestBody, err := os.CreateTemp("", "forcesniff-http3-body-*")
	if err != nil {
		writeHTTP3Response(w, reqID, started, http.StatusInsufficientStorage, http.Header{}, []byte(err.Error()), http3ProtocolLabel, requestProvenance)
		return
	}
	defer os.Remove(requestBody.Name())
	defer requestBody.Close()
	requestPreview := &http3BodyPreview{limit: http3MaxBody}
	requestSize, err := io.Copy(io.MultiWriter(requestBody, requestPreview), r.Body)
	_ = r.Body.Close()
	if err != nil {
		writeHTTP3Response(w, reqID, started, http.StatusBadRequest, http.Header{}, []byte("Failed to read HTTP/3 request body: "+err.Error()), http3ProtocolLabel, requestProvenance)
		return
	}
	if _, err := requestBody.Seek(0, io.SeekStart); err != nil {
		writeHTTP3Response(w, reqID, started, http.StatusInsufficientStorage, http.Header{}, []byte(err.Error()), http3ProtocolLabel, requestProvenance)
		return
	}
	body := requestPreview.body
	var forwardBody io.Reader = requestBody

	host := r.Host
	if host == "" && r.URL != nil {
		host = r.URL.Host
	}
	targetURL := absoluteHTTP3URL(r, host)
	headerEntries := headersToEntries(r.Header)
	bodyBase64, bodySize, bodyTruncated := captureBodyPreview(body, requestSize)
	clientAddress, clientPort := splitHostPortLoose(r.RemoteAddr)
	path := ""
	rawQuery := ""
	if r.URL != nil {
		path = r.URL.Path
		rawQuery = r.URL.RawQuery
	}
	requestData := RequestData{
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
	emitGRPCRequestStreamEvents(reqID, r.Header, path, body)

	action := Action{Type: "continue"}
	if currentDartCallback() != nil {
		encoded, err := jsonMarshal(requestData)
		if err == nil {
			if isRequestInterceptionEnabled() {
				ch := make(chan Action, 1)
				pendingRequests.Store(reqID, ch)
				if dispatchDartCallback(reqID, "request", encoded) {
					action = waitForPendingActionWithContext(r.Context(), reqID, ch, "http3 request", pendingActionTimeout)
				} else {
					pendingRequests.Delete(reqID)
					cacheRequestData(requestData)
				}
			} else if !dispatchDartCallback(reqID, "request_observe", encoded) {
				cacheRequestData(requestData)
			}
		}
	} else {
		cacheRequestData(requestData)
	}

	switch action.Type {
	case "drop":
		writeHTTP3Response(w, reqID, started, http.StatusForbidden, http.Header{"Content-Type": []string{"text/plain"}}, []byte("Request dropped by ForceSniff"), "HTTP/3", requestProvenance)
		return
	case "mock":
		status := normalizeMockStatusCode(action.StatusCode)
		header := http.Header{}
		applyActionHeaders(header, action.Headers)
		writeHTTP3Response(w, reqID, started, status, header, resolveActionBody(action), http3ProtocolLabel, requestProvenance)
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
		if hasActionBody(action) {
			body = resolveActionBody(action)
			forwardBody = bytes.NewReader(body)
			requestSize = int64(len(body))
		}
		if requestOps := selectBodyOps(action.BodyOps, "request"); len(requestOps) > 0 {
			if requestSize > http3MaxBody {
				writeHTTP3Response(w, reqID, started, http.StatusRequestEntityTooLarge, http.Header{}, []byte("HTTP/3 request body exceeds the interception edit limit"), http3ProtocolLabel, requestProvenance)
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
		writeHTTP3Response(w, reqID, started, http.StatusBadGateway, http.Header{"Content-Type": []string{"text/plain"}}, []byte(err.Error()), http3ProtocolLabel, requestProvenance)
		return
	}
	upstreamReq.ContentLength = requestSize
	copyForwardHeaders(upstreamReq.Header, r.Header)
	upstreamReq.Trailer = r.Trailer.Clone()
	upstreamResp, err := http3Client.Do(upstreamReq)
	if err != nil {
		writeHTTP3Response(w, reqID, started, http.StatusBadGateway, http.Header{"Content-Type": []string{"text/plain"}}, []byte(err.Error()), http3ProtocolLabel, requestProvenance)
		return
	}
	defer upstreamResp.Body.Close()
	if http3ResponseBodyOpsAllowed(upstreamResp, action.BodyOps) {
		respBody, readErr := io.ReadAll(io.LimitReader(upstreamResp.Body, http3MaxBody+1))
		if readErr != nil || int64(len(respBody)) > http3MaxBody {
			message := "HTTP/3 response body exceeds the interception edit limit"
			if readErr != nil {
				message = "Failed to read HTTP/3 response body: " + readErr.Error()
			}
			writeHTTP3Response(w, reqID, started, http.StatusBadGateway, http.Header{}, []byte(message), http3ProtocolLabel, requestProvenance)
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
	if err := rewriteSSEResponse(upstreamResp, reqID); err != nil {
		writeHTTP3Response(w, reqID, started, http.StatusBadGateway, http.Header{}, []byte(err.Error()), http3ProtocolLabel, requestProvenance)
		return
	}
	defer upstreamResp.Body.Close()
	streamHTTP3Response(w, reqID, started, upstreamResp, requestProvenance)
}

func writeHTTP3Response(w http.ResponseWriter, requestID int64, started time.Time, status int, header http.Header, body []byte, protocol string, requestProvenance map[string]any) {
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
	emitHTTP3Response(requestID, started, status, header, body, int64(len(body)), false, protocol, requestProvenance)
}

func emitHTTP3Response(requestID int64, started time.Time, status int, header http.Header, body []byte, total int64, incomplete bool, protocol string, requestProvenance map[string]any) {
	bodyBase64, bodySize, bodyTruncated := captureBodyPreview(body, total)
	completed := time.Now()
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
		TLSInfo: &TLSInfo{
			Protocol: "TLS 1.3",
		},
		Timestamp:        completed,
		SourceProvenance: responseSourceProvenance(requestProvenance, status),
	}
	emitGRPCResponseStreamEvents(requestID, status, header, body)
	if currentDartCallback() != nil {
		if encoded, err := jsonMarshal(responseData); err == nil && dispatchDartCallback(requestID, "response", encoded) {
			return
		}
	}
	cacheResponseData(responseData)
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

func streamHTTP3Response(w http.ResponseWriter, requestID int64, started time.Time, resp *http.Response, provenance map[string]any) {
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
	preview := &http3BodyPreview{limit: int64(maxCapturedBodyPreviewBytes)}
	total, err := io.Copy(io.MultiWriter(http3FlushWriter{w}, preview), resp.Body)
	for name, values := range resp.Trailer {
		w.Header()[name] = append([]string(nil), values...)
	}
	capturedHeader := resp.Header.Clone()
	for name, values := range resp.Trailer {
		capturedHeader[name] = append([]string(nil), values...)
	}
	emitHTTP3Response(requestID, started, resp.StatusCode, capturedHeader, preview.body, total, err != nil, http3ProtocolLabel, provenance)
	if err != nil {
		log.Printf("[PROXY] HTTP/3 response stream failed: %v", err)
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
