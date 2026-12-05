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
	if f.Request == nil || !isStreamingGRPCHeader(f.Request.Header) {
		return
	}
	f.Stream = true
	a.Request(f)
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
	} else {
		clearUpstreamFailureHeader(f.Response.Header)
		clearUpstreamFailureHeader(f.Response.Trailer)
	}
	if f.Request != nil && f.Request.URL != nil {
		filterHTTP3Advertisement(f.Request.URL.Host, f.Response.Header)
	}
	if isStreamingGRPCHeader(f.Response.Header) || isSSEResponse(f.Response.Header) {
		f.Stream = true
	}
	if f.Stream || resolveResponseContentLength(f.Response) >= streamLargeBodiesThresholdBytes {
		a.emitStreamingResponseHeaders(f)
	}
}

func (a *ForceSniffAddon) emitStreamingResponseHeaders(f *proxy.Flow) {
	raw, ok := a.flowMeta.Load(f.Id)
	if !ok {
		return
	}
	meta := raw.(*flowMetadata)
	if meta.streamHeadersEmitted || !meta.consumer.available() {
		return
	}
	meta.streamHeadersEmitted = true
	resp := f.Response
	startedAt := time.Now()
	preview := *resp
	preview.Header = resp.Header.Clone()
	protocol, tls, policy, timing := popResponseMetadata(&preview)
	if protocol == "" {
		protocol = meta.proto
	}
	payload, _ := json.Marshal(ResponseData{
		RequestID:        meta.reqID,
		StatusCode:       resp.StatusCode,
		HeaderEntries:    headersToEntries(preview.Header),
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
	if !f.Stream || f.Request == nil || !isStreamingGRPCHeader(f.Request.Header) {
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
	service, method := parseGRPCPath(f.Request.URL.Path)
	observer := &grpcIncrementalCapture{
		consumer:  meta.consumer,
		requestID: meta.reqID,
		direction: webSocketDirectionClientToServer,
		service:   service,
		method:    method,
		encoding:  f.Request.Header.Get("grpc-encoding"),
	}
	return &grpcStreamReader{source: body, capture: observer}
}

func (a *ForceSniffAddon) StreamResponseModifier(f *proxy.Flow, body io.Reader) io.Reader {
	if !f.Stream || f.Response == nil {
		return body
	}
	raw, ok := a.flowMeta.Load(f.Id)
	if !ok {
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
	preview := &http3BodyPreview{limit: int64(capturePreviewLimit())}
	return &grpcStreamReader{source: body, capture: capture, preview: preview, onDone: func(total int64, err error) {
		meta.streamResponseSize = total
		meta.streamResponseIncomplete = err != nil
		original := f.Response.Body
		f.Response.Body = preview.body
		a.Response(f)
		f.Response.Body = original
	}}
}

type grpcStreamReader struct {
	source  io.Reader
	capture *grpcIncrementalCapture
	preview *http3BodyPreview
	total   int64
	once    sync.Once
	onDone  func(int64, error)
}

func (r *grpcStreamReader) Read(p []byte) (int, error) {
	n, err := r.source.Read(p)
	if n > 0 {
		r.total += int64(n)
		if r.capture != nil {
			r.capture.consume(p[:n])
		}
		if r.preview != nil {
			r.preview.Write(p[:n])
		}
	}
	if err != nil {
		r.once.Do(func() {
			if r.capture != nil {
				r.capture.finish()
			}
			captureErr := err
			if err == io.EOF {
				captureErr = nil
			}
			if r.onDone != nil {
				r.onDone(r.total, captureErr)
			}
		})
	}
	return n, err
}

func (r *grpcStreamReader) Close() error {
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
