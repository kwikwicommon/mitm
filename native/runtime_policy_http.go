package mitm

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/lqqyt2423/go-mitmproxy/proxy"
)

func evaluatePublishedRequest(ctx context.Context, program *publishedPolicy, request RequestData, input policyRequestSnapshot, gatewayRule gatewayDomainRule, body ...[]byte) Action {
	consumer := runtimeEventConsumerFromContext(ctx)
	ctx = withRuntimeEventConsumer(ctx, consumer)
	decision := applicationDecision{
		event:  policyEventMetadata{PolicyRevision: program.Revision},
		action: Action{Type: "continue"},
	}
	if !localRuntimeProbe(request.URL, request.HeaderEntries) {
		if gatewayRule.Action == "pause" {
			decision.breakpoint = true
			decision.breakpointID = gatewayRule.Host
		} else {
			decision = program.decide(input, "request", false, false)
		}
	}
	request.policyEventMetadata = decision.event
	if decision.breakpoint && consumer.available() {
		return program.hold(ctx, request.ID, "request", decision.breakpointID, func(pending *breakpointEvent) bool {
			request.Breakpoint = pending
			return emitNativePolicyEventForConsumer(consumer, request.ID, "request", request, body...)
		})
	}
	emitNativePolicyEventForConsumer(consumer, request.ID, "request_observe", request, body...)
	return decision.action
}

func (a *ForceSniffAddon) completePublishedResponse(f *proxy.Flow, meta *flowMetadata, data ResponseData) {
	program := meta.program
	consumer := meta.consumer
	ctx := withRuntimeEventConsumer(proxyRequestContext(f.Request), consumer)
	ctx = contextWithPolicy(ctx, program)
	resp := f.Response
	mutable := !f.Stream && !meta.streamMessagesEmitted && resp.StatusCode >= 200
	writable := mutable && !data.BodyTruncated && f.Request.Method != http.MethodHead && resp.StatusCode != http.StatusPartialContent
	view := responsePolicyView(meta.policyRequest, data, resp.Body, writable)
	decision := applicationDecision{event: policyEventMetadata{PolicyRevision: program.Revision}}
	if !localRuntimeProbe(f.Request.URL.String(), headersToEntries(f.Request.Header)) {
		decision = program.decide(view, "response", mutable, writable)
	}
	data.policyEventMetadata = decision.event
	changed := mutable && decision.action.Type == "modify"
	if changed {
		applyResponseAction(f, decision.action, writable)
	}
	if mutable && decision.breakpoint && consumer.available() {
		data = publishedResponseSnapshot(f.Response, data, meta.sourceProvenance)
		data.ResponseMutable = true
		data.ResponseBodyWritable = writable
		data.RequestMethod, data.RequestURL = f.Request.Method, f.Request.URL.String()
		action := program.hold(ctx, meta.reqID, "response", decision.breakpointID, func(pending *breakpointEvent) bool {
			data.Breakpoint = pending
			return emitNativePolicyEventForConsumer(consumer, meta.reqID, "response", data, f.Response.Body)
		})
		applyResponseAction(f, action, writable)
		if ctx.Err() != nil || action.Type == "drop" {
			if data.SourceProvenance == nil {
				data.SourceProvenance = map[string]any{}
			}
			outcome := "aborted"
			if ctx.Err() != nil {
				outcome = "cancelled"
			}
			data.SourceProvenance["responseOutcome"] = outcome
		}
		changed = true
	}
	if changed {
		filterHTTP3Advertisement(f.Request.URL.Host, f.Response.Header)
		data = publishedResponseSnapshot(f.Response, data, meta.sourceProvenance)
		emitNativePolicyEventForConsumer(consumer, meta.reqID, "response_final", data, f.Response.Body)
		return
	}
	emitNativePolicyEventForConsumer(consumer, meta.reqID, "response_observe", data, f.Response.Body)
}

func publishedResponseSnapshot(response *proxy.Response, data ResponseData, provenance map[string]any) ResponseData {
	data.Breakpoint = nil
	data.ResponseMutable = false
	data.ResponseBodyWritable = false
	data.RequestMethod, data.RequestURL = "", ""
	data.StatusCode = response.StatusCode
	data.HeaderEntries = headersToEntries(captureResponseHeaders(response))
	data.BodyBase64, data.BodySize, data.BodyTruncated = captureBodyPreview(response.Body, resolveResponseContentLength(response))
	data.ContentEncoding = response.Header.Get("Content-Encoding")
	if provenance != nil {
		observed := responseSourceProvenance(provenance, response.StatusCode)
		if outcome := data.SourceProvenance["responseOutcome"]; outcome != nil {
			observed["responseOutcome"] = outcome
		}
		if failure := data.SourceProvenance["transportFailure"]; failure != nil {
			observed["transportFailure"] = failure
		}
		data.SourceProvenance = observed
	}
	return data
}

func emitNativePolicyEventForConsumer(consumer *runtimeEventConsumer, id int64, kind string, payload any, bodies ...[]byte) bool {
	if !consumer.available() {
		return false
	}
	if data, ok := payload.(ResponseData); ok && data.streamBody != nil && data.streamBody.Size() == data.BodySize {
		data.BodyTruncated = false
		encoded, err := json.Marshal(data)
		if err == nil && consumer.dispatchStream(id, kind, encoded, data.streamBody) {
			return true
		}
		// The lane was full or retired. A bounded preview is still useful.
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return false
	}
	if len(bodies) != 0 {
		return consumer.dispatchBody(id, kind, string(encoded), bodies[0])
	}
	return consumer.dispatch(id, kind, string(encoded))
}

func localRuntimeProbe(rawURL string, headers []HeaderEntry) bool {
	destination, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	host := net.ParseIP(destination.Hostname())
	if host == nil || !host.IsLoopback() {
		return false
	}
	for _, header := range headers {
		if strings.EqualFold(header.Name, "X-ForceSniff-Runtime-Probe") && strings.HasPrefix(header.Value, "probe-") {
			return destination.Path == "/__forcesniff_runtime_probe/"+header.Value ||
				destination.Path == "/__forcesniff_diagnostics_probe/"+header.Value
		}
	}
	return false
}
