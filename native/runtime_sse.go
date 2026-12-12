package mitm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

var (
	sseRewriteRules   []SSERewriteRule
	sseRewriteRulesMu sync.RWMutex
)

type SSERewriteRule struct {
	ID           string `json:"id,omitempty"`
	EventPattern string `json:"eventPattern,omitempty"`
	DataPattern  string `json:"dataPattern,omitempty"`
	UseRegex     bool   `json:"useRegex,omitempty"`
	ReplaceEvent string `json:"replaceEvent,omitempty"`
	ReplaceData  string `json:"replaceData,omitempty"`
	Drop         bool   `json:"drop,omitempty"`
}

type sseEvent struct {
	hasData      bool
	event        string
	data         string
	id           string
	retry        string
	raw          []byte
	rawFields    []sseRawField
	matchedRules []string
}

type sseRawField struct {
	name  string
	value string
}

type SSEEventData struct {
	policyEventMetadata
	MatchedRuleIDs []string  `json:"matchedRuleIds,omitempty"`
	MessageID      int64     `json:"messageId"`
	RequestID      int64     `json:"requestId"`
	Timestamp      time.Time `json:"timestamp"`
	Event          string    `json:"event"`
	Data           string    `json:"data"`
	ID             string    `json:"id,omitempty"`
	Retry          string    `json:"retry,omitempty"`
	Size           int       `json:"size"`
	Dropped        bool      `json:"dropped"`
}

func SetSSERewriteRules(rulesJSON string) error {
	if strings.TrimSpace(rulesJSON) == "" {
		sseRewriteRulesMu.Lock()
		sseRewriteRules = nil
		sseRewriteRulesMu.Unlock()
		return nil
	}

	var rules []SSERewriteRule
	if err := json.Unmarshal([]byte(rulesJSON), &rules); err != nil {
		return err
	}

	sseRewriteRulesMu.Lock()
	sseRewriteRules = rules
	sseRewriteRulesMu.Unlock()
	debugProxy("[PROXY] loaded %d SSE rewrite rule(s)", len(rules))
	return nil
}

func validateSSERules(rules []SSERewriteRule) error {
	if len(rules) > 128 {
		return fmt.Errorf("at most 128 SSE rewrite rules are supported")
	}
	for index, rule := range rules {
		for _, pattern := range []string{rule.EventPattern, rule.DataPattern} {
			if len(pattern) > 4096 {
				return fmt.Errorf("SSE rule %d exceeds the pattern limit", index+1)
			}
			if rule.UseRegex && pattern != "" {
				if _, err := regexp.Compile(pattern); err != nil {
					return fmt.Errorf("invalid SSE rewrite rule %d: %w", index+1, err)
				}
			}
		}
	}
	return nil
}

func rewriteSSEResponse(resp *http.Response, requestIDs ...int64) error {
	if resp == nil || resp.Header == nil || !isSSEResponse(resp.Header) {
		return nil
	}

	requestID := int64(0)
	if len(requestIDs) > 0 {
		requestID = requestIDs[0]
	}
	ctx := context.Background()
	if resp.Request != nil {
		ctx = resp.Request.Context()
	}
	return rewriteSSEResponseWithContext(ctx, resp, requestID)
}

func rewriteSSEResponseWithContext(ctx context.Context, resp *http.Response, requestID int64) error {
	if resp == nil || !isSSEResponse(resp.Header) {
		return nil
	}
	program := policyFromContext(ctx)
	if program == nil && requestID != 0 {
		program = policyForRequest(requestID)
	}
	ctx = contextWithPolicy(ctx, program)
	var rules []SSERewriteRule
	if program != nil {
		rules = program.network.sse
	} else {
		sseRewriteRulesMu.RLock()
		rules = append([]SSERewriteRule(nil), sseRewriteRules...)
		sseRewriteRulesMu.RUnlock()
	}
	consumer := runtimeEventConsumerFromContext(ctx)
	if len(rules) == 0 && (requestID == 0 || !consumer.available()) {
		return nil
	}

	resp.Body = newStreamingSSEBody(resp.Body, requestID, rules, withRuntimeEventConsumer(ctx, consumer))
	resp.ContentLength = -1
	resp.Header.Del("Content-Length")
	return nil
}

func newStreamingSSEBody(source io.ReadCloser, requestID int64, rules []SSERewriteRule, contexts ...context.Context) io.ReadCloser {
	parent := streamingContext(contexts)
	ctx, cancel := context.WithCancel(withRuntimeEventConsumer(parent, runtimeEventConsumerFromContext(parent)))
	reader, writer := io.Pipe()
	safeGo("sse-stream", func() {
		defer cancel()
		err := streamSSEBody(ctx, source, writer, requestID, rules)
		if err != nil {
			_ = writer.CloseWithError(err)
			return
		}
		_ = writer.Close()
	}, func() { _ = writer.CloseWithError(io.ErrUnexpectedEOF) })
	return &streamingSSEBody{PipeReader: reader, source: source, cancel: cancel}
}

type streamingSSEBody struct {
	*io.PipeReader
	source io.ReadCloser
	cancel context.CancelFunc
}

func (b *streamingSSEBody) Close() error {
	b.cancel()
	err := b.PipeReader.Close()
	if b.source != nil {
		if sourceErr := b.source.Close(); err == nil {
			err = sourceErr
		}
	}
	return err
}

func streamSSEBody(ctx context.Context, source io.ReadCloser, writer *io.PipeWriter, requestID int64, rules []SSERewriteRule) error {
	if source == nil {
		return nil
	}
	defer source.Close()
	reader := bufio.NewScanner(source)
	reader.Buffer(make([]byte, 4096), sseBodyLimit()+2)
	reader.Split(splitSSEStreamLine)
	var eventBuffer bytes.Buffer

	flush := func() error {
		if eventBuffer.Len() == 0 {
			return nil
		}
		payload := append([]byte(nil), eventBuffer.Bytes()...)
		eventBuffer.Reset()
		events := parseSSEEvents(payload)
		if len(events) == 0 {
			_, err := writer.Write(payload)
			return err
		}
		if len(events) == 1 {
			events[0].raw = payload
		}
		for _, event := range events {
			rendered, err := processStreamingSSEEvent(requestID, event, rules, ctx)
			if err != nil {
				return err
			}
			if len(rendered) == 0 {
				continue
			}
			if _, err := writer.Write(rendered); err != nil {
				return err
			}
		}
		return nil
	}

	for reader.Scan() {
		line := reader.Bytes()
		if eventBuffer.Len()+len(line) > sseBodyLimit() {
			return fmt.Errorf("SSE event exceeds streaming limit of %d bytes", sseBodyLimit())
		}
		eventBuffer.Write(line)
		if len(bytes.TrimRight(line, "\r\n")) == 0 {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	if err := reader.Err(); err != nil {
		return err
	}
	// An unterminated event is forwarded as received, but is not dispatched.
	if eventBuffer.Len() > 0 {
		_, err := writer.Write(eventBuffer.Bytes())
		return err
	}
	return nil
}

func splitSSEStreamLine(data []byte, atEOF bool) (int, []byte, error) {
	for i, value := range data {
		if value != '\r' && value != '\n' {
			continue
		}
		end := i + 1
		if value == '\r' {
			if end == len(data) && !atEOF {
				return 0, nil, nil
			}
			if end < len(data) && data[end] == '\n' {
				end++
			}
		}
		return end, data[:end], nil
	}
	if atEOF && len(data) > 0 {
		return len(data), data, nil
	}
	return 0, nil, nil
}

func processStreamingSSEEvent(requestID int64, event sseEvent, rules []SSERewriteRule, contexts ...context.Context) ([]byte, error) {
	ctx := streamingContext(contexts)
	if len(event.raw) > 0 && !event.hasData {
		return event.raw, nil
	}
	rewrittenEvent := event
	dropped := false
	changed := false
	for _, rule := range rules {
		matched, nextEvent, err := applySSERule(rule, rewrittenEvent)
		if err != nil {
			return nil, err
		}
		if !matched {
			continue
		}
		if rule.ID != "" {
			nextEvent.matchedRules = append(nextEvent.matchedRules, rule.ID)
			rewrittenEvent.matchedRules = nextEvent.matchedRules
		}
		if rule.Drop {
			debugProxy("[PROXY] dropped SSE event by rule %s (%s)", rule.ID, rewrittenEvent.event)
			dropped = true
			changed = true
			break
		}
		if sseEventFieldsChanged(rewrittenEvent, nextEvent) {
			rewrittenEvent = nextEvent
			changed = true
			debugProxy("[PROXY] rewrote SSE event by rule %s (%s)", rule.ID, rewrittenEvent.event)
		}
	}

	messageID := nextNativeStreamMessageID()
	if dropped {
		emitSSEEvent(messageID, requestID, rewrittenEvent, true, false, ctx)
		return nil, nil
	}
	action := emitSSEEvent(messageID, requestID, rewrittenEvent, false, true, ctx)
	switch action.Type {
	case "drop":
		if policyFromContext(ctx) == nil {
			emitSSEEvent(nextNativeStreamMessageID(), requestID, rewrittenEvent, true, false, ctx)
		}
		return nil, nil
	case "modify":
		modifiedBody := resolveActionBody(action)
		if len(modifiedBody) > sseBodyLimit() {
			return nil, fmt.Errorf(
				"modified SSE event payload %d exceeds %d bytes",
				len(modifiedBody),
				sseBodyLimit(),
			)
		}
		rewrittenEvent.data = string(modifiedBody)
		changed = true
	}
	if !changed && len(event.raw) > 0 {
		return event.raw, nil
	}
	rendered := renderSSEEvents([]sseEvent{rewrittenEvent})
	if len(rendered) > sseBodyLimit() {
		return nil, fmt.Errorf(
			"rewritten SSE event payload %d exceeds %d bytes",
			len(rendered),
			sseBodyLimit(),
		)
	}
	return rendered, nil
}

func emitSSEEvent(messageID int64, requestID int64, event sseEvent, dropped bool, allowInterception bool, contexts ...context.Context) Action {
	ctx := streamingContext(contexts)
	consumer := runtimeEventConsumerFromContext(ctx)
	if requestID == 0 || !consumer.available() {
		return Action{Type: "continue"}
	}
	if event.event == "" {
		event.event = "message"
	}
	data := SSEEventData{
		MessageID:      messageID,
		RequestID:      requestID,
		Timestamp:      time.Now(),
		Event:          event.event,
		Data:           event.data,
		ID:             event.id,
		Retry:          event.retry,
		Size:           len(event.data),
		Dropped:        dropped,
		MatchedRuleIDs: event.matchedRules,
	}
	if program := policyFromContext(ctx); program != nil {
		data.PolicyRevision = program.Revision
		hold, ruleID := program.config.StreamBreakpoints.match(requestID, "sse_event", "server_to_client", streamPolicyPreview(data.Data, data.Event), program.evaluate)
		if hold && allowInterception && !dropped {
			ctx = withRuntimeEventConsumer(ctx, consumer)
			return program.hold(ctx, messageID, "sse_event", ruleID, func(pending *breakpointEvent) bool {
				data.Breakpoint = pending
				return emitNativePolicyEventForConsumer(consumer, messageID, "sse_event", data)
			})
		}
		emitNativePolicyEventForConsumer(consumer, messageID, "sse_event", data)
		return Action{Type: "continue"}
	}
	jsonBytes, err := json.Marshal(data)
	if err != nil {
		debugProxy("[PROXY] failed to encode SSE event: %v", err)
		return Action{Type: "continue"}
	}
	if !allowInterception || !isRequestInterceptionEnabled() || dropped {
		consumer.dispatch(messageID, "sse_event", string(jsonBytes))
		return Action{Type: "continue"}
	}

	ch := make(chan Action, 1)
	if !consumer.registerPendingAction(messageID, ch) {
		return Action{Type: "continue"}
	}
	if !consumer.dispatch(messageID, "sse_event", string(jsonBytes)) {
		pendingRequests.Delete(messageID)
		return Action{Type: "continue"}
	}
	return waitForPendingActionWithContext(withRuntimeEventConsumer(ctx, consumer), messageID, ch, "SSE event", pendingActionTimeout)
}

func canRewriteSSEBody(resp *http.Response) bool {
	if resp.ContentLength < 0 {
		debugProxy("[PROXY] skipped SSE rewrite for unbounded stream")
		return false
	}
	if resp.ContentLength > int64(sseBodyLimit()) {
		debugProxy(
			"[PROXY] skipped SSE rewrite because body size %d exceeds %d bytes",
			resp.ContentLength,
			sseBodyLimit(),
		)
		return false
	}
	return true
}

func readLimitedSSEBody(body io.ReadCloser) ([]byte, error) {
	if body == nil {
		return nil, nil
	}
	limitedReader := io.LimitReader(body, int64(sseBodyLimit())+1)
	bodyBytes, err := io.ReadAll(limitedReader)
	if err != nil {
		return nil, err
	}
	if len(bodyBytes) > sseBodyLimit() {
		return nil, fmt.Errorf("SSE body exceeds rewrite limit of %d bytes", sseBodyLimit())
	}
	return bodyBytes, nil
}

func applySSERulesToPayload(payload []byte, rules []SSERewriteRule) ([]byte, bool, error) {
	events := parseSSEEvents(payload)
	if len(events) == 0 {
		return payload, false, nil
	}

	rewrittenEvents := make([]sseEvent, 0, len(events))
	changed := false
	for _, event := range events {
		dropEvent := false
		rewrittenEvent := event
		for _, rule := range rules {
			matched, nextEvent, err := applySSERule(rule, rewrittenEvent)
			if err != nil {
				return nil, false, err
			}
			if !matched {
				continue
			}
			if rule.Drop {
				debugProxy("[PROXY] dropped SSE event by rule %s (%s)", rule.ID, rewrittenEvent.event)
				dropEvent = true
				changed = true
				break
			}
			if sseEventFieldsChanged(rewrittenEvent, nextEvent) {
				rewrittenEvent = nextEvent
				changed = true
				debugProxy("[PROXY] rewrote SSE event by rule %s (%s)", rule.ID, rewrittenEvent.event)
			}
		}
		if dropEvent {
			continue
		}
		rewrittenEvents = append(rewrittenEvents, rewrittenEvent)
	}

	if !changed {
		return payload, false, nil
	}
	rendered := renderSSEEvents(rewrittenEvents)
	if len(rendered) > sseBodyLimit() {
		return nil, false, fmt.Errorf(
			"rewritten SSE body %d exceeds %d bytes",
			len(rendered),
			sseBodyLimit(),
		)
	}
	return rendered, true, nil
}

func applySSERule(rule SSERewriteRule, event sseEvent) (bool, sseEvent, error) {
	matchedEvent, rewrittenEvent, err := evaluateSSEField(rule.EventPattern, rule.UseRegex, rule.ReplaceEvent, event.event)
	if err != nil {
		return false, event, err
	}
	matchedData, rewrittenData, err := evaluateSSEField(rule.DataPattern, rule.UseRegex, rule.ReplaceData, event.data)
	if err != nil {
		return false, event, err
	}

	if rule.EventPattern != "" && !matchedEvent {
		return false, event, nil
	}
	if rule.DataPattern != "" && !matchedData {
		return false, event, nil
	}
	if rule.EventPattern == "" && rule.DataPattern == "" && !rule.Drop {
		return false, event, nil
	}

	nextEvent := event
	if rule.EventPattern != "" && rewrittenEvent != event.event {
		nextEvent.event = rewrittenEvent
	}
	if rule.DataPattern != "" && rewrittenData != event.data {
		nextEvent.data = rewrittenData
	}
	return true, nextEvent, nil
}

func sseEventFieldsChanged(left sseEvent, right sseEvent) bool {
	return left.event != right.event ||
		left.data != right.data ||
		left.id != right.id ||
		left.retry != right.retry
}

func evaluateSSEField(pattern string, useRegex bool, replacement string, value string) (bool, string, error) {
	if pattern == "" {
		return false, value, nil
	}

	if useRegex {
		compiled, err := regexp.Compile(pattern)
		if err != nil {
			return false, value, err
		}
		if !compiled.MatchString(value) {
			return false, value, nil
		}
		return true, compiled.ReplaceAllString(value, replacement), nil
	}

	if !strings.Contains(value, pattern) {
		return false, value, nil
	}
	return true, strings.ReplaceAll(value, pattern, replacement), nil
}

func parseSSEEvents(payload []byte) []sseEvent {
	normalized := strings.ReplaceAll(strings.TrimPrefix(string(payload), "\ufeff"), "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	lines := strings.Split(normalized, "\n")

	events := make([]sseEvent, 0)
	current := sseEvent{}
	var dataLines []string
	var rawLines []string

	flush := func() {
		if len(dataLines) == 0 && current.event == "" && current.id == "" && current.retry == "" {
			rawLines = nil
			return
		}
		current.data = strings.Join(dataLines, "\n")
		if current.event == "" {
			current.event = "message"
		}
		current.raw = []byte(strings.Join(rawLines, "\n") + "\n\n")
		events = append(events, current)
		current = sseEvent{}
		dataLines = nil
		rawLines = nil
	}

	for _, line := range lines {
		if line == "" {
			flush()
			continue
		}
		rawLines = append(rawLines, line)
		if strings.HasPrefix(line, ":") {
			continue
		}

		field, value, ok := splitSSEField(line)
		if !ok {
			field = line
			value = ""
		}

		switch field {
		case "event":
			current.event = value
			current.rawFields = append(current.rawFields, sseRawField{name: field, value: value})
		case "data":
			current.hasData = true
			dataLines = append(dataLines, value)
			current.rawFields = append(current.rawFields, sseRawField{name: field, value: value})
		case "id":
			if strings.ContainsRune(value, '\x00') {
				continue
			}
			current.id = value
			current.rawFields = append(current.rawFields, sseRawField{name: field, value: value})
		case "retry":
			if value == "" || strings.IndexFunc(value, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
				continue
			}
			current.retry = value
			current.rawFields = append(current.rawFields, sseRawField{name: field, value: value})
		default:
			current.rawFields = append(current.rawFields, sseRawField{name: field, value: value})
			continue
		}
	}

	flush()
	return events
}

func splitSSEField(line string) (string, string, bool) {
	separator := strings.IndexByte(line, ':')
	if separator < 0 {
		return "", "", false
	}
	value := line[separator+1:]
	if strings.HasPrefix(value, " ") {
		value = value[1:]
	}
	return line[:separator], value, true
}

func renderSSEEvents(events []sseEvent) []byte {
	var builder strings.Builder
	for _, event := range events {
		if len(event.rawFields) > 0 {
			renderSSEEventFromRawFields(&builder, event)
		} else {
			renderSSEEventCanonical(&builder, event)
		}
		builder.WriteByte('\n')
	}
	return []byte(builder.String())
}

func renderSSEEventCanonical(builder *strings.Builder, event sseEvent) {
	if event.event != "" {
		builder.WriteString("event: ")
		builder.WriteString(event.event)
		builder.WriteByte('\n')
	}
	for _, line := range strings.Split(event.data, "\n") {
		builder.WriteString("data: ")
		builder.WriteString(line)
		builder.WriteByte('\n')
	}
	if event.id != "" {
		builder.WriteString("id: ")
		builder.WriteString(event.id)
		builder.WriteByte('\n')
	}
	if event.retry != "" {
		builder.WriteString("retry: ")
		builder.WriteString(event.retry)
		builder.WriteByte('\n')
	}
}

func renderSSEEventFromRawFields(builder *strings.Builder, event sseEvent) {
	renderedEvent := false
	renderedData := false
	renderedID := false
	renderedRetry := false

	for _, field := range event.rawFields {
		switch field.name {
		case "event":
			renderSSEField(builder, field.name, event.event)
			renderedEvent = true
		case "data":
			if !renderedData {
				renderSSEDataFields(builder, event.data)
				renderedData = true
			}
		case "id":
			renderSSEField(builder, field.name, event.id)
			renderedID = true
		case "retry":
			renderSSEField(builder, field.name, event.retry)
			renderedRetry = true
		default:
			renderSSEField(builder, field.name, field.value)
		}
	}

	if !renderedEvent && event.event != "" && event.event != "message" {
		renderSSEField(builder, "event", event.event)
	}
	if !renderedData {
		renderSSEDataFields(builder, event.data)
	}
	if !renderedID && event.id != "" {
		renderSSEField(builder, "id", event.id)
	}
	if !renderedRetry && event.retry != "" {
		renderSSEField(builder, "retry", event.retry)
	}
}

func renderSSEDataFields(builder *strings.Builder, data string) {
	for _, line := range strings.Split(data, "\n") {
		renderSSEField(builder, "data", line)
	}
}

func renderSSEField(builder *strings.Builder, name string, value string) {
	builder.WriteString(name)
	builder.WriteString(": ")
	builder.WriteString(value)
	builder.WriteByte('\n')
}
