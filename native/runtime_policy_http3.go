package mitm

import (
	"bytes"
	"io"
	"net/http"

	"github.com/lqqyt2423/go-mitmproxy/proxy"
)

type http3PolicyEvent struct {
	streamBody *CapturedStreamBody
	data    policyEventMetadata
	observe func(ResponseData, []byte) policyEventMetadata
}

func preparePublishedHTTP3Response(req *http.Request, requestID int64, input policyRequestSnapshot, response *http.Response, program *publishedPolicy) (policyEventMetadata, error) {
	consumer := runtimeEventConsumerFromContext(req.Context())
	event := policyEventMetadata{PolicyRevision: program.Revision}
	mutable := response.ContentLength <= int64(capturePreviewLimit()) &&
		responseCandidateNeedsBuffer(program, input, requestID, response.StatusCode, response.Header)
	if !mutable {
		return event, nil
	}
	original := response.Body
	body, err := io.ReadAll(io.LimitReader(original, int64(capturePreviewLimit())+1))
	if err != nil {
		return event, err
	}
	if len(body) > capturePreviewLimit() {
		response.Body = &prefixedResponseBody{Reader: io.MultiReader(bytes.NewReader(body), original), Closer: original}
		return event, nil
	}
	_ = original.Close()
	writable := req.Method != http.MethodHead && response.StatusCode != http.StatusPartialContent
	data := ResponseData{
		RequestID: requestID, StatusCode: response.StatusCode,
		HeaderEntries: headersToEntries(response.Header), ContentEncoding: response.Header.Get("Content-Encoding"),
		ProtocolVersion: http3ProtocolLabel,
	}
	view := responsePolicyView(input, data, body, writable)
	decision := program.decide(view, "response", true, writable)
	flow := &proxy.Flow{
		Request:  &proxy.Request{Method: req.Method},
		Response: &proxy.Response{StatusCode: response.StatusCode, Header: response.Header, Body: body, Trailer: response.Trailer},
	}
	applyResponseAction(flow, decision.action, writable)
	data.policyEventMetadata = decision.event
	if decision.breakpoint && consumer.available() {
		data = publishedResponseSnapshot(flow.Response, data, nil)
		data.ResponseMutable = true
		data.ResponseBodyWritable = writable
		data.RequestMethod, data.RequestURL = req.Method, req.URL.String()
		ctx := withRuntimeEventConsumer(req.Context(), consumer)
		action := program.hold(ctx, requestID, "response", decision.breakpointID, func(pending *breakpointEvent) bool {
			data.Breakpoint = pending
			return emitNativePolicyEventForConsumer(consumer, requestID, "response", data, flow.Response.Body)
		})
		applyResponseAction(flow, action, writable)
	}
	response.StatusCode, response.Header, response.Trailer = flow.Response.StatusCode, flow.Response.Header, flow.Response.Trailer
	response.Body = io.NopCloser(bytes.NewReader(flow.Response.Body))
	response.ContentLength = int64(len(flow.Response.Body))
	return decision.event, nil
}

func observePublishedHTTP3Response(program *publishedPolicy, input policyRequestSnapshot, data ResponseData, body []byte) policyEventMetadata {
	view := responsePolicyView(input, data, body, false)
	return program.decide(view, "response", false, false).event
}

type prefixedResponseBody struct {
	io.Reader
	io.Closer
}
