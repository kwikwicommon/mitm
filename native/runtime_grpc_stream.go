package mitm

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/lqqyt2423/go-mitmproxy/proxy"
)

func (a *ForceSniffAddon) Requestheaders(f *proxy.Flow) {
	a.recordMobileTunnelSource(f)
	if f.Request == nil || f.Request.URL == nil || f.Request.Method == http.MethodConnect {
		return
	}
	a.beginRequest(f)
	if f.Response != nil {
		return
	}
	limit := int64(streamLargeBodiesThresholdBytes)
	if a.standalone {
		limit = mobileBodyPreviewBytes
	}
	length := resolveRequestContentLength(f.Request)
	f.Stream = isStreamingGRPCHeader(f.Request.Header) || length < 0 || length >= limit
	if f.Stream || length == 0 {
		a.Request(f)
	}
}

func (a *ForceSniffAddon) Responseheaders(f *proxy.Flow) {
	if f.Response == nil {
		return
	}
	if raw, ok := a.flowMeta.Load(f.Id); ok {
		meta := raw.(*flowMetadata)
		if failure := takeUpstreamFailure(f.Response, meta.reqID); failure != nil {
			meta.upstreamFailure = failure
		}
		// Upload streaming and response buffering are independent decisions.
		f.Stream = !needsBufferedResponse(meta, f.Response)
	} else {
		f.Stream = true
		clearUpstreamFailureHeader(f.Response.Header)
		clearUpstreamFailureHeader(f.Response.Trailer)
	}
	if f.Request != nil && f.Request.URL != nil {
		filterHTTP3Advertisement(f.Request.URL.Host, f.Response.Header)
	}
	if isStreamingGRPCHeader(f.Response.Header) || isSSEResponse(f.Response.Header) {
		f.Stream = true
	}
	if resolveResponseContentLength(f.Response) >= streamLargeBodiesThresholdBytes {
		f.Stream = true
	}
	if f.Stream {
		a.emitStreamingResponseHeaders(f)
	}
}

func needsBufferedResponse(meta *flowMetadata, resp *proxy.Response) bool {
	if isStreamingGRPCHeader(resp.Header) || isSSEResponse(resp.Header) {
		return false
	}
	if isGRPCHeader(resp.Header) || responseBodyOpsAllowed(meta, resp) {
		return true
	}
	program := meta.program
	if program == nil {
		return meta.consumer.available() && isRequestInterceptionEnabled()
	}
	return responseCandidateNeedsBuffer(program, meta.policyRequest, meta.reqID, resp.StatusCode, resp.Header)
}

func responseCandidateNeedsBuffer(program *publishedPolicy, input policyRequestSnapshot, id int64, status int, header http.Header) bool {
	if !program.responseRules || status < 200 || isSSEResponse(header) || isStreamingGRPCHeader(header) {
		return false
	}
	snapshot := responsePolicyView(input, ResponseData{
		RequestID: id, StatusCode: status, HeaderEntries: headersToEntries(header),
	}, nil, false)
	result, err := program.evaluate(map[string]any{
		"phase": "responseCandidate", "ruleAssets": program.config.RuleAssets, "request": snapshot.request,
		"requestTextComplete": snapshot.requestTextComplete, "responseTextComplete": false,
	})
	needsBuffer, ok := result["needsBuffer"].(bool)
	return err != nil || !ok || needsBuffer
}

func (a *ForceSniffAddon) emitStreamingResponseHeaders(f *proxy.Flow) {
	raw, ok := a.flowMeta.Load(f.Id)
	if !ok {
		return
	}
	meta := raw.(*flowMetadata)
	if meta.streamHeadersEmitted {
		return
	}
	meta.streamHeadersEmitted = true
	resp := f.Response
	startedAt := time.Now()
	protocol, tls, policy, timing := popResponseMetadata(resp)
	meta.upstreamProtocol, meta.upstreamTLS = protocol, tls
	meta.upstreamPolicy, meta.upstreamTiming = policy, timing
	if !meta.consumer.available() {
		return
	}
	if protocol == "" {
		protocol = meta.proto
	}
	payload, _ := json.Marshal(ResponseData{
		RequestID:        meta.reqID,
		StatusCode:       resp.StatusCode,
		HeaderEntries:    headersToEntries(resp.Header),
		ProtocolVersion:  protocol,
		TLSInfo:          tls,
		TrafficPolicy:    policy,
		Timing:           timing,
		IsSSE:            isSSEResponse(resp.Header),
		Duration:         startedAt.Sub(meta.startTime).Milliseconds(),
		Timestamp:        startedAt,
		SourceProvenance: attachUpstreamFailure(nil, meta.upstreamFailure),
	})
	meta.consumer.dispatch(meta.reqID, "response_headers", string(payload))
}

func (a *ForceSniffAddon) StreamRequestModifier(f *proxy.Flow, body io.Reader) io.Reader {
	if !f.Stream || f.Request == nil || body == nil || body == http.NoBody {
		return body
	}
	raw, ok := a.flowMeta.Load(f.Id)
	if !ok {
		return body
	}
	meta := raw.(*flowMetadata)
	if !meta.consumer.available() {
		return body
	}
	var observer *grpcIncrementalCapture
	if isStreamingGRPCHeader(f.Request.Header) {
		service, method := parseGRPCPath(f.Request.URL.Path)
		observer = &grpcIncrementalCapture{
			consumer:  meta.consumer,
			requestID: meta.reqID,
			direction: webSocketDirectionClientToServer,
			service:   service,
			method:    method,
			encoding:  f.Request.Header.Get("grpc-encoding"),
		}
	}
	preview := &http3BodyPreview{limit: int64(capturePreviewLimit())}
	data := meta.requestData
	data.RequestStreaming = false
	if meta.program != nil {
		data.PolicyRevision = meta.program.Revision
	}
	declared := resolveRequestContentLength(f.Request)
	reader := &grpcStreamReader{source: body, capture: observer, preview: preview, onDone: func(total int64, err error) {
		data.BodyBase64, data.BodySize, data.BodyTruncated = meta.consumer.preview(preview.body, total)
		data.BodyTruncated = data.BodyTruncated || (err != nil && total != declared) || (declared > total)
		emitNativePolicyEventForConsumer(meta.consumer, meta.reqID, "request_observe", data, preview.body)
	}}
	f.OnDone(func() { reader.finish(io.ErrUnexpectedEOF) })
	return reader
}

func (a *ForceSniffAddon) StreamResponseModifier(f *proxy.Flow, body io.Reader) io.Reader {
	if !f.Stream || f.Response == nil {
		return body
	}
	raw, ok := a.flowMeta.Load(f.Id)
	if !ok {
		popResponseMetadata(f.Response)
		return body
	}
	meta := raw.(*flowMetadata)
	meta.streamMessagesEmitted = true
	a.emitStreamingResponseHeaders(f)
	var capture *grpcIncrementalCapture
	if meta.consumer.available() && isStreamingGRPCHeader(f.Response.Header) {
		emitGRPCMetadata(meta.consumer, meta.reqID, webSocketDirectionServerToClient, f.Response.Header, f.Response.StatusCode, "", "", false)
		capture = &grpcIncrementalCapture{
			consumer:  meta.consumer,
			requestID: meta.reqID,
			direction: webSocketDirectionServerToClient,
			encoding:  f.Response.Header.Get("grpc-encoding"),
		}
	}
	preview := newStreamingBodyCapture(meta.consumer, resolveResponseContentLength(f.Response))
	if meta.isSSE || isSSEResponse(f.Response.Header) || capture != nil {
		preview.allowed = false
	}
	reader := &grpcStreamReader{source: body, capture: capture, preview: preview, onDone: func(total int64, err error) {
		defer preview.release()
		meta.streamResponseSize = total
		meta.streamResponseIncomplete = err != nil
		original := f.Response.Body
		meta.streamBody = preview.complete(err)
		f.Response.Body = preview.preview.body
		a.Response(f)
		f.Response.Body = original
	}}
	// The downstream writer can fail before the next upstream Read.
	f.OnDone(func() { reader.finish(io.ErrUnexpectedEOF) })
	return reader
}

type grpcStreamReader struct {
	source  io.Reader
	capture *grpcIncrementalCapture
	preview io.Writer
	total   int64
	mu      sync.Mutex
	ended   bool
	onDone  func(int64, error)
}

func (r *grpcStreamReader) Read(p []byte) (int, error) {
	// Close may interrupt a blocked upload. Never hold the capture mutex
	// while reading the transport or dispatching a terminal event.
	n, err := r.source.Read(p)
	if n > 0 {
		r.record(p[:n])
	}
	if err != nil {
		r.finish(err)
	}
	return n, err
}

func (r *grpcStreamReader) record(chunk []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ended {
		return
	}
	r.total += int64(len(chunk))
	if r.capture != nil {
		r.capture.consume(chunk)
	}
	if r.preview != nil {
		_, _ = r.preview.Write(chunk)
	}
}

func (r *grpcStreamReader) finish(err error) {
	r.mu.Lock()
	if r.ended {
		r.mu.Unlock()
		return
	}
	r.ended = true
	r.mu.Unlock()
	if r.capture != nil {
		r.capture.finish()
	}
	if err == io.EOF {
		err = nil
	}
	if r.onDone != nil {
		r.onDone(r.total, err)
	}
}

func (r *grpcStreamReader) Close() error {
	defer r.finish(io.ErrUnexpectedEOF)
	if closer, ok := r.source.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

type grpcIncrementalCapture struct {
	consumer    *runtimeEventConsumer
	requestID   int64
	direction   string
	service     string
	method      string
	encoding    string
	header      [5]byte
	headerBytes int
	remaining   uint32
	declared    uint32
	payload     []byte
	index       int
}

func (c *grpcIncrementalCapture) consume(data []byte) {
	receivedAt := time.Now()
	for len(data) > 0 {
		if c.headerBytes < 5 {
			copied := copy(c.header[c.headerBytes:], data)
			c.headerBytes += copied
			data = data[copied:]
			if c.headerBytes < 5 {
				return
			}
			c.declared = binary.BigEndian.Uint32(c.header[1:])
			c.remaining = c.declared
			if c.remaining == 0 {
				c.emit(false, receivedAt)
				c.headerBytes = 0
				c.payload = nil
				continue
			}
		}
		consumed := len(data)
		if uint64(consumed) > uint64(c.remaining) {
			consumed = int(c.remaining)
		}
		keep := capturePreviewLimit() - len(c.payload)
		if keep > consumed {
			keep = consumed
		}
		if keep > 0 {
			c.payload = append(c.payload, data[:keep]...)
		}
		c.remaining -= uint32(consumed)
		data = data[consumed:]
		if c.remaining == 0 {
			c.emit(false, receivedAt)
			c.headerBytes = 0
			c.payload = nil
		}
	}
}

func (c *grpcIncrementalCapture) finish() {
	if c.headerBytes > 0 {
		c.emit(true, time.Now())
		c.headerBytes = 0
		c.payload = nil
	}
}

func (c *grpcIncrementalCapture) emit(incomplete bool, receivedAt time.Time) {
	c.index++
	messageID := nextNativeStreamMessageID()
	compressed := c.header[0] != 0
	declared := c.declared
	payload := c.payload
	if c.headerBytes < len(c.header) {
		compressed = false
		declared = uint32(c.headerBytes)
		payload = c.header[:c.headerBytes]
	}
	payloadBase64, previewTruncated := encodeGRPCPayloadPreview(payload)
	truncated := incomplete || previewTruncated || uint32(len(payload)) < declared
	hint := grpcDecodeHint(compressed, truncated)
	var fields []protobufFieldHint
	if !compressed && !truncated {
		fields, hint = heuristicProtobufFields(payload)
	}
	if incomplete {
		hint = "gRPC stream ended before the complete message was received."
	}
	emitGRPCMessageData(c.consumer, GRPCMessageData{
		MessageID:      messageID,
		RequestID:      c.requestID,
		Timestamp:      receivedAt,
		Direction:      c.direction,
		Index:          c.index,
		Compressed:     compressed,
		GRPCEncoding:   c.encoding,
		DeclaredLength: int64(declared),
		PayloadBase64:  payloadBase64,
		Size:           int(declared),
		Service:        c.service,
		Method:         c.method,
		Truncated:      truncated,
		DecodeError:    hint,
		ProtobufFields: fields,
	})
}

// gRPC-Web has its own framing and remains on the buffered decoder.
func isStreamingGRPCHeader(header http.Header) bool {
	return isGRPCHeader(header) && !strings.Contains(strings.ToLower(header.Get("Content-Type")), "grpc-web")
}
