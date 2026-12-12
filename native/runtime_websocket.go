package mitm

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	webSocketDirectionClientToServer = "client_to_server"
	webSocketDirectionServerToClient = "server_to_client"
)

var (
	webSocketFrameRules   []WebSocketFrameRule
	webSocketFrameRulesMu sync.RWMutex
	webSocketConnections  sync.Map
)

type WebSocketFrameRule struct {
	ID          string `json:"id,omitempty"`
	Host        string `json:"host,omitempty"`
	compiled    *regexp.Regexp
	Direction   string `json:"direction,omitempty"`
	Opcode      *int   `json:"opcode,omitempty"`
	Pattern     string `json:"pattern,omitempty"`
	UseRegex    bool   `json:"useRegex,omitempty"`
	Replacement string `json:"replacement,omitempty"`
	Drop        bool   `json:"drop,omitempty"`
}

type webSocketFrame struct {
	fin          bool
	rsv          byte
	opcode       byte
	masked       bool
	maskKey      [4]byte
	payload      []byte
	matchedRules []string
}

type WebSocketFrameData struct {
	policyEventMetadata
	MatchedRuleIDs []string  `json:"matchedRuleIds,omitempty"`
	MessageID      int64     `json:"messageId"`
	RequestID      int64     `json:"requestId"`
	Timestamp      time.Time `json:"timestamp"`
	Direction      string    `json:"direction"`
	Opcode         int       `json:"opcode"`
	OpcodeName     string    `json:"opcodeName"`
	Fin            bool      `json:"fin"`
	Masked         bool      `json:"masked"`
	Size           int       `json:"size"`
	PayloadBase64  string    `json:"payloadBase64,omitempty"`
	Text           string    `json:"text,omitempty"`
	Dropped        bool      `json:"dropped"`
	Injected       bool      `json:"injected,omitempty"`
	CaptureLimitReached bool `json:"captureLimitReached,omitempty"`
}

type webSocketFramePolicyState struct {
	fragmentedMessage bool
}

// Both directions share a single capture budget. The transport remains usable
// when recording stops, including for a frame larger than the memory limit.
type webSocketCaptureBudget struct {
	mu      sync.Mutex
	frames  int
	bytes   uint64
	stopped bool
}

func (b *webSocketCaptureBudget) reserve(ctx context.Context, id int64, direction string, size uint64) bool {
	b.mu.Lock()
	if b.stopped {
		b.mu.Unlock()
		return false
	}
	if size <= uint64(webSocketFrameLimit()) && b.frames < maxWebSocketSessionFrameCount && size <= maxWebSocketSessionPayloadBytes-b.bytes {
		b.frames++
		b.bytes += size
		b.mu.Unlock()
		return true
	}
	b.stopped = true
	b.mu.Unlock()
	if id != 0 {
		messageID := nextNativeStreamMessageID()
		emitNativePolicyEventForConsumer(runtimeEventConsumerFromContext(ctx), messageID, "websocket_frame", WebSocketFrameData{
			MessageID: messageID, RequestID: id, Timestamp: time.Now(), Direction: direction,
			Opcode: -1, OpcodeName: "captureLimitReached", Fin: true, CaptureLimitReached: true,
		})
	}
	return false
}

type webSocketConnectionHandle struct {
	budget          webSocketCaptureBudget
	requestID       int64
	ctx             context.Context
	host            string
	clientWriter    net.Conn
	upstreamWriter  net.Conn
	clientWriteMu   sync.Mutex
	upstreamWriteMu sync.Mutex
}

func SetWebSocketFrameRules(rulesJSON string) error {
	rules, err := compileWebSocketFrameRules(rulesJSON)
	if err != nil {
		return err
	}
	webSocketFrameRulesMu.Lock()
	webSocketFrameRules = rules
	webSocketFrameRulesMu.Unlock()
	debugProxy("[PROXY] loaded %d WebSocket frame rule(s)", len(rules))
	return nil
}

func compileWebSocketFrameRules(rulesJSON string) ([]WebSocketFrameRule, error) {
	if strings.TrimSpace(rulesJSON) == "" {
		return nil, nil
	}
	var rules []WebSocketFrameRule
	if err := json.Unmarshal([]byte(rulesJSON), &rules); err != nil {
		return nil, err
	}

	if len(rules) > 32 {
		return nil, fmt.Errorf("at most 32 WebSocket frame rules are supported")
	}
	for index := range rules {
		rule := &rules[index]
		if len(rule.Pattern) > 4096 || len(rule.Replacement) > 16384 {
			return nil, fmt.Errorf("WebSocket frame rule %d exceeds the pattern or replacement limit", index+1)
		}
		if rule.UseRegex {
			compiled, err := regexp.Compile(rule.Pattern)
			if err != nil {
				return nil, fmt.Errorf("WebSocket frame rule %d: %w", index+1, err)
			}
			if compiled.NumSubexp() > 32 {
				return nil, fmt.Errorf("WebSocket frame rule %d exceeds the capture group limit", index+1)
			}
			rule.compiled = compiled
		}
	}
	return rules, nil
}

func (g *runtimeGateway) serveWebSocketUpgrade(
	conn net.Conn,
	reader *bufio.Reader,
	req *http.Request,
	targetAddress string,
	scheme string,
) error {
	connectionHost := targetAddress
	startedAt := time.Now()
	consumer := runtimeEventConsumerFromContext(req.Context())
	req = req.WithContext(withRuntimeEventConsumer(req.Context(), consumer))
	trace := newTrafficPolicyTrace()
	if err := applyRequestThrottleWithContext(req.Context(), estimateWebSocketHandshakeSize(req), trace, connectionHost); err != nil {
		return err
	}

	upstreamReq := buildWebSocketUpstreamRequest(req, targetAddress, scheme)
	originalURL := *upstreamReq.URL
	requestID := requestIDFromHeader(req.Header.Get(forcesniffRequestIDHeader))
	program := policyFromContext(req.Context())
	var policyInput policyRequestSnapshot
	directPolicyCapture := requestID == 0 && program != nil
	if directPolicyCapture {
		requestID = nextNativeEventID()
		data := webSocketHandshakeRequest(conn, requestID, startedAt, upstreamReq)
		policyInput = requestPolicyView(data, nil)
		rule := gatewayRuleWithPolicy(req.Context(), originalURL.Host)
		action := Action{Type: "drop"}
		if rule.Action != "block" {
			action = evaluatePublishedRequest(req.Context(), program, data, policyInput, rule)
		}
		switch action.Type {
		case "drop", "mock":
			if action.Type == "drop" {
				action = Action{Type: "mock", StatusCode: http.StatusForbidden, Body: "Request dropped by ForceSniff"}
			}
			mock := buildMockResponseWithContext(req.Context(), action)
			response := &http.Response{StatusCode: mock.StatusCode, Header: mock.Header,
				Body: io.NopCloser(bytes.NewReader(mock.Body)), ContentLength: int64(len(mock.Body))}
			return writeGatewayResponse(bufio.NewWriter(conn), response)
		case "modify":
			applyModifyActionToRequest(rawHTTPRequestAdapter{req: upstreamReq}, action)
		}
	}
	upstreamReq = applyReverseProxyRule(upstreamReq)
	targetAddress = targetAddressFromRequest(upstreamReq)
	targetScheme := upstreamReq.URL.Scheme
	if targetScheme == "" {
		targetScheme = scheme
	}

	upstreamConn, tlsState, err := dialWebSocketTarget(req, targetAddress, targetScheme, trace)
	if err != nil {
		return err
	}
	_ = upstreamConn.SetDeadline(time.Now().Add(runtimeGatewayDialTimeout))
	if err := upstreamReq.Write(upstreamConn); err != nil {
		_ = upstreamConn.Close()
		return err
	}

	upstreamReader := bufio.NewReader(upstreamConn)
	response, err := http.ReadResponse(upstreamReader, upstreamReq)
	if err != nil {
		_ = upstreamConn.Close()
		return err
	}

	if response.StatusCode == http.StatusSwitchingProtocols {
		_ = upstreamConn.SetDeadline(time.Time{})
		response.Header.Del("Sec-WebSocket-Extensions")
	}
	writer := bufio.NewWriter(conn)
	if err := response.Write(writer); err != nil {
		_ = response.Body.Close()
		_ = upstreamConn.Close()
		return err
	}
	if err := writer.Flush(); err != nil {
		_ = response.Body.Close()
		_ = upstreamConn.Close()
		return err
	}
	_ = response.Body.Close()

	if response.StatusCode != http.StatusSwitchingProtocols {
		_ = upstreamConn.Close()
		return nil
	}
	legacyCapture := requestID == 0 && consumer.available()
	if legacyCapture {
		requestID = nextNativeEventID()
		data := webSocketHandshakeRequest(conn, requestID, startedAt, upstreamReq)
		data.URL, data.Host, data.Path, data.Query = originalURL.String(), originalURL.Host, originalURL.Path, originalURL.RawQuery
		emitNativePolicyEventForConsumer(consumer, requestID, "request_observe", data)
	}
	if legacyCapture || directPolicyCapture {
		header := response.Header.Clone()
		for _, name := range []string{forcesniffUpstreamProtocolHeader, forcesniffUpstreamTLSInfoHeader, forcesniffTrafficPolicyHeader} {
			header.Del(name)
		}
		finishedAt := time.Now()
		responseData := ResponseData{
			RequestID: requestID, StatusCode: response.StatusCode,
			HeaderEntries: headersToEntries(header), ProtocolVersion: response.Proto,
			IsWebSocket: true, Timestamp: finishedAt,
			Duration: finishedAt.Sub(startedAt).Milliseconds(),
		}
		if tlsState != nil {
			responseData.TLSInfo = extractTLSInfo(tlsState)
		}
		if directPolicyCapture {
			view := responsePolicyView(policyInput, responseData, nil, false)
			responseData.policyEventMetadata = program.decide(view, "response", false, false).event
		}
		emitNativePolicyEventForConsumer(consumer, requestID, "response_observe", responseData)
	}

	clientReadConn := &bufferedConn{
		Conn:   conn,
		reader: reader,
	}
	upstreamReadConn := &bufferedConn{
		Conn:   upstreamConn,
		reader: upstreamReader,
	}

	return proxyWebSocketFrames(requestID, clientReadConn, conn, upstreamReadConn, upstreamConn, connectionHost, req.Context())
}

func webSocketHandshakeRequest(conn net.Conn, id int64, started time.Time, request *http.Request) RequestData {
	address, port := resolveClientAddress(conn)
	target := request.URL
	return RequestData{
		ID: id, Method: request.Method, URL: target.String(), Host: target.Host, Path: target.Path,
		Query: target.RawQuery, Protocol: target.Scheme, ProtocolVersion: request.Proto,
		HeaderEntries: headersToEntries(request.Header), IsWebSocket: true,
		Timestamp: started, ClientAddress: address, ClientPort: port,
	}
}

func proxyWebSocketFrames(
	requestID int64,
	clientReader net.Conn,
	clientWriter net.Conn,
	upstreamReader net.Conn,
	upstreamWriter net.Conn,
	host string,
	parent context.Context,
) error {
	errChan := make(chan error, 2)
	ctx, cancel := context.WithCancel(withRuntimeEventConsumer(parent, runtimeEventConsumerFromContext(parent)))
	defer cancel()
	handle := &webSocketConnectionHandle{
		requestID:      requestID,
		ctx:            ctx,
		host:           host,
		clientWriter:   clientWriter,
		upstreamWriter: upstreamWriter,
	}
	if requestID != 0 {
		webSocketConnections.Store(requestID, handle)
		defer webSocketConnections.Delete(requestID)
	}

	// Both pumps may be blocked in Read when the owning session is cancelled.
	// Closing the endpoints is the cancellation signal for those socket reads.
	closeSockets := sync.OnceFunc(func() {
		_ = clientWriter.Close()
		_ = upstreamWriter.Close()
		_ = clientReader.Close()
		_ = upstreamReader.Close()
	})
	stopClose := context.AfterFunc(ctx, guardedWorker("websocket-cancel", closeSockets, nil))
	defer stopClose()
	failed := func() { errChan <- io.ErrUnexpectedEOF }
	safeGo("websocket-upload", func() {
		errChan <- forwardWebSocketFrames(
			ctx,
			clientReader,
			upstreamWriter,
			requestID,
			webSocketDirectionClientToServer,
			true,
			&handle.upstreamWriteMu,
			host,
			&handle.budget,
		)
	}, failed)
	safeGo("websocket-download", func() {
		errChan <- forwardWebSocketFrames(
			ctx,
			upstreamReader,
			clientWriter,
			requestID,
			webSocketDirectionServerToClient,
			false,
			&handle.clientWriteMu,
			host,
			&handle.budget,
		)
	}, failed)

	err := <-errChan
	cancel()
	closeSockets()
	secondErr := <-errChan
	if err == nil {
		err = secondErr
	}
	return err
}

func forwardWebSocketFrames(
	ctx context.Context,
	reader net.Conn,
	writer net.Conn,
	requestID int64,
	direction string,
	maskOutgoing bool,
	writeMu *sync.Mutex,
	host string,
	budget *webSocketCaptureBudget,
) error {
	policyState := &webSocketFramePolicyState{}
	for {
		var prefix bytes.Buffer
		frame, length, err := readWebSocketHeader(io.TeeReader(reader, &prefix))
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}

		if err := policyState.validateAndRecordFrame(direction, frame); err != nil {
			debugProxy("[PROXY] closing WebSocket proxy for %s: %v", direction, err)
			return err
		}
		if !budget.reserve(ctx, requestID, direction, length) {
			// The incoming masking direction is already correct. Forward the
			// original header, mask and payload without allocating the frame.
			if err := relayWebSocketFrame(writer, writeMu, &prefix, reader, int64(length)); err != nil {
				return err
			}
			if frame.opcode == 0x8 {
				return nil
			}
			continue
		}
		if err := readWebSocketPayload(reader, &frame, length); err != nil {
			return err
		}
		dropFrame, applyErr := applyWebSocketFrameRulesWithContext(ctx, host, direction, &frame)
		if applyErr != nil {
			return applyErr
		}
		if dropFrame {
			emitWebSocketFrame(nextNativeStreamMessageID(), requestID, direction, frame, true, false, false, ctx)
			continue
		}
		if err := applyWebSocketThrottleWithContext(ctx, direction, len(frame.payload), host); err != nil {
			if errors.Is(err, errThrottlePacketLoss) {
				emitWebSocketFrame(nextNativeStreamMessageID(), requestID, direction, frame, true, false, false, ctx)
				continue
			}
			return err
		}

		action := emitWebSocketFrame(
			nextNativeStreamMessageID(),
			requestID,
			direction,
			frame,
			false,
			false,
			isWebSocketDataOpcode(frame.opcode),
			ctx,
		)
		switch action.Type {
		case "drop":
			if isWebSocketControlOpcode(frame.opcode) {
				if err := writeWebSocketFrameLocked(writer, writeMu, frame, maskOutgoing); err != nil {
					return err
				}
				if frame.opcode == 0x8 {
					return nil
				}
				continue
			}
			if policyFromContext(ctx) == nil {
				emitWebSocketFrame(nextNativeStreamMessageID(), requestID, direction, frame, true, false, false, ctx)
			}
			continue
		case "modify":
			if !isWebSocketDataOpcode(frame.opcode) {
				break
			}
			modifiedPayload := resolveActionBody(action)
			if len(modifiedPayload) > webSocketFrameLimit() {
				return fmt.Errorf(
					"modified WebSocket frame payload %d exceeds %d bytes",
					len(modifiedPayload),
					webSocketFrameLimit(),
				)
			}
			frame.payload = modifiedPayload
		}
		if err := writeWebSocketFrameLocked(writer, writeMu, frame, maskOutgoing); err != nil {
			return err
		}
		if frame.opcode == 0x8 {
			return nil
		}
	}
}

func SendWebSocketMessage(requestID int64, direction string, opcode int, payloadBase64 string) bool {
	value, ok := webSocketConnections.Load(requestID)
	if !ok {
		return false
	}
	handle, ok := value.(*webSocketConnectionHandle)
	if !ok {
		return false
	}

	payload, err := base64.StdEncoding.DecodeString(payloadBase64)
	if err != nil {
		debugProxy("[PROXY] failed to decode WebSocket console payload: %v", err)
		return false
	}
	if len(payload) > webSocketFrameLimit() {
		debugProxy(
			"[PROXY] rejected WebSocket console payload %d bytes above %d byte limit",
			len(payload),
			webSocketFrameLimit(),
		)
		return false
	}

	if direction == "" {
		direction = webSocketDirectionClientToServer
	}
	if direction != webSocketDirectionClientToServer && direction != webSocketDirectionServerToClient {
		return false
	}
	if opcode < 0 || opcode > 0xF || !isWebSocketInjectableOpcode(byte(opcode)) {
		return false
	}
	if !isValidWebSocketInjectablePayload(byte(opcode), payload) {
		return false
	}
	frame := webSocketFrame{
		fin:     true,
		opcode:  byte(opcode),
		masked:  direction == webSocketDirectionClientToServer,
		payload: payload,
	}

	if !handle.budget.reserve(handle.ctx, requestID, direction, uint64(len(payload))) {
		return false
	}
	if err := applyWebSocketThrottle(direction, len(frame.payload), handle.host); err != nil {
		if errors.Is(err, errThrottlePacketLoss) {
			emitWebSocketFrame(nextNativeStreamMessageID(), requestID, direction, frame, true, true, false, handle.ctx)
			return true
		}
		debugProxy("[PROXY] failed to apply WebSocket console throttle: %v", err)
		return false
	}

	switch direction {
	case webSocketDirectionClientToServer:
		if err := writeWebSocketFrameLocked(handle.upstreamWriter, &handle.upstreamWriteMu, frame, true); err != nil {
			debugProxy("[PROXY] failed to inject WebSocket client frame: %v", err)
			return false
		}
	case webSocketDirectionServerToClient:
		if err := writeWebSocketFrameLocked(handle.clientWriter, &handle.clientWriteMu, frame, false); err != nil {
			debugProxy("[PROXY] failed to inject WebSocket server frame: %v", err)
			return false
		}
	}

	emitWebSocketFrame(nextNativeStreamMessageID(), requestID, direction, frame, false, true, false, handle.ctx)
	return true
}

func applyWebSocketFrameRules(host, direction string, frame *webSocketFrame) (bool, error) {
	return applyWebSocketFrameRulesWithContext(nil, host, direction, frame)
}

func applyWebSocketFrameRulesWithContext(ctx context.Context, host, direction string, frame *webSocketFrame) (bool, error) {
	if frame == nil || !frame.fin || frame.rsv != 0 || !isWebSocketDataOpcode(frame.opcode) {
		return false, nil
	}

	var rules []WebSocketFrameRule
	if program := policyFromContext(ctx); program != nil {
		rules = program.network.websocket
	} else {
		webSocketFrameRulesMu.RLock()
		rules = append([]WebSocketFrameRule(nil), webSocketFrameRules...)
		webSocketFrameRulesMu.RUnlock()
	}

	if len(rules) == 0 {
		return false, nil
	}

	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	for _, rule := range rules {
		if (rule.Host != "" && !strings.EqualFold(rule.Host, host)) ||
			!matchesWebSocketDirection(rule.Direction, direction) {
			continue
		}
		if rule.Opcode != nil && byte(*rule.Opcode) != frame.opcode {
			continue
		}

		payloadText := string(frame.payload)
		matched, rewritten, err := evaluateWebSocketRule(rule, payloadText)
		if err != nil {
			return false, err
		}
		if !matched {
			continue
		}
		if rule.ID != "" {
			frame.matchedRules = append(frame.matchedRules, rule.ID)
		}
		if rule.Drop {
			debugProxy("[PROXY] dropped WebSocket frame by rule %s (%s)", rule.ID, direction)
			return true, nil
		}
		if len(rewritten) > webSocketFrameLimit() {
			debugProxy("[PROXY] skipped oversized WebSocket frame rewrite for rule %s", rule.ID)
			continue
		}
		if rewritten != payloadText {
			frame.payload = []byte(rewritten)
			debugProxy("[PROXY] rewrote WebSocket frame by rule %s (%s)", rule.ID, direction)
		}
	}

	return false, nil
}

func (s *webSocketFramePolicyState) validateAndRecordFrame(direction string, frame webSocketFrame) error {
	if err := validateWebSocketFrameDirection(direction, frame); err != nil {
		return err
	}
	if err := s.validateFragmentSequence(frame); err != nil {
		return err
	}
	return nil
}

func relayWebSocketFrame(dst io.Writer, mu *sync.Mutex, prefix *bytes.Buffer, source io.Reader, size int64) error {
	mu.Lock()
	defer mu.Unlock()
	if _, err := prefix.WriteTo(dst); err != nil {
		return err
	}
	_, err := io.CopyN(dst, source, size)
	return err
}

func validateWebSocketFrameDirection(direction string, frame webSocketFrame) error {
	switch direction {
	case webSocketDirectionClientToServer:
		if !frame.masked {
			return fmt.Errorf("client WebSocket frame is not masked")
		}
	case webSocketDirectionServerToClient:
		if frame.masked {
			return fmt.Errorf("server WebSocket frame is masked")
		}
	}
	return nil
}

func (s *webSocketFramePolicyState) validateFragmentSequence(frame webSocketFrame) error {
	if isWebSocketControlOpcode(frame.opcode) {
		return nil
	}
	switch frame.opcode {
	case 0x0:
		if !s.fragmentedMessage {
			return fmt.Errorf("WebSocket continuation frame without fragmented message")
		}
		if frame.fin {
			s.fragmentedMessage = false
		}
	case 0x1, 0x2:
		if s.fragmentedMessage {
			return fmt.Errorf("WebSocket data frame started before fragmented message completed")
		}
		if !frame.fin {
			s.fragmentedMessage = true
		}
	}
	return nil
}

func matchesWebSocketDirection(expected string, actual string) bool {
	switch strings.TrimSpace(strings.ToLower(expected)) {
	case "", "any":
		return true
	case webSocketDirectionClientToServer:
		return actual == webSocketDirectionClientToServer
	case webSocketDirectionServerToClient:
		return actual == webSocketDirectionServerToClient
	default:
		return false
	}
}

func evaluateWebSocketRule(rule WebSocketFrameRule, payload string) (bool, string, error) {
	if rule.Pattern == "" {
		return true, payload, nil
	}

	if rule.UseRegex {
		compiled := rule.compiled
		if compiled == nil {
			var err error
			compiled, err = regexp.Compile(rule.Pattern)
			if err != nil {
				return false, "", fmt.Errorf("invalid WebSocket frame regex %q: %w", rule.Pattern, err)
			}
		}
		if !compiled.MatchString(payload) {
			return false, payload, nil
		}
		if rule.Drop {
			return true, payload, nil
		}
		const maxMatches = 4096
		matches := compiled.FindAllStringSubmatchIndex(payload, maxMatches+1)
		if len(matches) > maxMatches {
			return true, payload, nil
		}
		size := len(payload)
		expansions := strings.Count(rule.Replacement, "$")
		for _, match := range matches {
			longestGroup := match[1] - match[0]
			size += len(rule.Replacement) + expansions*longestGroup - longestGroup
			if size > webSocketFrameLimit() {
				return true, payload, nil
			}
		}
		return true, compiled.ReplaceAllString(payload, rule.Replacement), nil
	}

	if !strings.Contains(payload, rule.Pattern) {
		return false, payload, nil
	}
	if rule.Drop {
		return true, payload, nil
	}
	growth := len(rule.Replacement) - len(rule.Pattern)
	if growth > 0 && len(payload)+growth*strings.Count(payload, rule.Pattern) > webSocketFrameLimit() {
		return true, payload, nil
	}
	return true, strings.ReplaceAll(payload, rule.Pattern, rule.Replacement), nil
}

func buildWebSocketUpstreamRequest(req *http.Request, targetAddress string, scheme string) *http.Request {
	upstreamPath := "/"
	rawPath := ""
	rawQuery := ""
	if req.URL != nil {
		if req.URL.Path != "" {
			upstreamPath = req.URL.Path
		}
		rawPath = req.URL.RawPath
		rawQuery = req.URL.RawQuery
	}

	cloned := req.Clone(req.Context())
	cloned.URL = &url.URL{
		Scheme:   scheme,
		Host:     targetAddress,
		Path:     upstreamPath,
		RawPath:  rawPath,
		RawQuery: rawQuery,
	}
	cloned.RequestURI = ""
	cloned.Host = targetAddress
	cloned.Header = req.Header.Clone()
	cloned.Header.Del("Proxy-Connection")
	cloned.Header.Del("Proxy-Authenticate")
	cloned.Header.Del("Proxy-Authorization")
	cloned.Header.Del("Sec-WebSocket-Extensions")
	stripForceSniffRequestHeaders(cloned.Header)
	cloned.Body = nil
	cloned.ContentLength = 0
	return cloned
}

func requestIDFromHeader(value string) int64 {
	requestID, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil {
		return 0
	}
	return requestID
}

func emitWebSocketFrame(
	messageID int64,
	requestID int64,
	direction string,
	frame webSocketFrame,
	dropped bool,
	injected bool,
	allowInterception bool,
	contexts ...context.Context,
) Action {
	ctx := streamingContext(contexts)
	consumer := runtimeEventConsumerFromContext(ctx)
	if requestID == 0 || !consumer.available() {
		return Action{Type: "continue"}
	}

	data := WebSocketFrameData{
		MessageID:      messageID,
		RequestID:      requestID,
		Timestamp:      time.Now(),
		Direction:      direction,
		Opcode:         int(frame.opcode),
		OpcodeName:     webSocketOpcodeName(frame.opcode),
		Fin:            frame.fin,
		Masked:         frame.masked,
		Size:           len(frame.payload),
		PayloadBase64:  base64.StdEncoding.EncodeToString(frame.payload),
		Dropped:        dropped,
		Injected:       injected,
		MatchedRuleIDs: frame.matchedRules,
	}
	if utf8.Valid(frame.payload) {
		data.Text = string(frame.payload)
	}

	if program := policyFromContext(ctx); program != nil {
		data.PolicyRevision = program.Revision
		hold, ruleID := program.config.StreamBreakpoints.match(requestID, "websocket_frame", direction, streamPolicyPreview(data.Text, data.PayloadBase64), program.evaluate)
		if hold && allowInterception && !dropped {
			ctx = withRuntimeEventConsumer(ctx, consumer)
			return program.hold(ctx, messageID, "websocket_frame", ruleID, func(pending *breakpointEvent) bool {
				data.Breakpoint = pending
				return emitNativePolicyEventForConsumer(consumer, messageID, "websocket_frame", data)
			})
		}
		emitNativePolicyEventForConsumer(consumer, messageID, "websocket_frame", data)
		return Action{Type: "continue"}
	}

	jsonBytes, err := json.Marshal(data)
	if err != nil {
		debugProxy("[PROXY] failed to encode WebSocket frame: %v", err)
		return Action{Type: "continue"}
	}
	if !allowInterception || !isRequestInterceptionEnabled() || dropped {
		consumer.dispatch(messageID, "websocket_frame", string(jsonBytes))
		return Action{Type: "continue"}
	}

	ch := make(chan Action, 1)
	if !consumer.registerPendingAction(messageID, ch) {
		return Action{Type: "continue"}
	}
	if !consumer.dispatch(messageID, "websocket_frame", string(jsonBytes)) {
		pendingRequests.Delete(messageID)
		return Action{Type: "continue"}
	}
	return waitForPendingActionWithContext(withRuntimeEventConsumer(ctx, consumer), messageID, ch, "WebSocket frame", pendingActionTimeout)
}

func webSocketOpcodeName(opcode byte) string {
	switch opcode {
	case 0x0:
		return "continuation"
	case 0x1:
		return "text"
	case 0x2:
		return "binary"
	case 0x8:
		return "close"
	case 0x9:
		return "ping"
	case 0xA:
		return "pong"
	default:
		return "reserved"
	}
}

func dialWebSocketTarget(
	req *http.Request,
	targetAddress string,
	scheme string,
	trace *TrafficPolicyTrace,
) (net.Conn, *tls.ConnectionState, error) {
	if usesDirectConnectDial() {
		engineForContext(req.Context()).ResolveDialAddress(targetAddress, trace)
	}
	baseConn, err := dialConnectTarget(req.Context(), targetAddress)
	if err != nil {
		return nil, nil, err
	}

	if !isSecureWebSocketScheme(scheme) {
		return baseConn, nil, nil
	}

	clientCertificate, err := resolvePublishedClientCertificate(req.Context(), serverNameForAddress(targetAddress))
	if err != nil {
		_ = baseConn.Close()
		return nil, nil, err
	}
	tlsConn := tls.Client(baseConn, &tls.Config{
		ServerName:         serverNameForAddress(targetAddress),
		InsecureSkipVerify: false,
		MinVersion:         tls.VersionTLS12,
		NextProtos:         []string{"http/1.1"},
		Certificates:       nonNilCertificates(clientCertificate),
	})
	dialCtx, cancel := contextWithDefaultTimeout(req.Context(), runtimeGatewayDialTimeout)
	defer cancel()
	if err := tlsConn.HandshakeContext(dialCtx); err != nil {
		_ = baseConn.Close()
		return nil, nil, err
	}
	state := tlsConn.ConnectionState()
	return tlsConn, &state, nil
}

func estimateWebSocketHandshakeSize(req *http.Request) int {
	if req == nil {
		return 0
	}
	requestURI := "/"
	if req.URL != nil && req.URL.RequestURI() != "" {
		requestURI = req.URL.RequestURI()
	}
	size := len(req.Method) + 1 + len(requestURI) + 1 + len(req.Proto) + 2
	for name, values := range req.Header {
		for _, value := range values {
			size += len(name) + len(value) + 4
		}
	}
	return size + 2
}

func usesDirectConnectDial() bool {
	upstreamProxyMutex.RLock()
	defer upstreamProxyMutex.RUnlock()
	return strings.TrimSpace(upstreamProxyURL) == ""
}

func isSecureWebSocketScheme(scheme string) bool {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "https", "wss":
		return true
	default:
		return false
	}
}

func serverNameForAddress(address string) string {
	host, _, err := net.SplitHostPort(address)
	if err == nil {
		return host
	}
	return address
}

func readWebSocketHeader(reader io.Reader) (webSocketFrame, uint64, error) {
	var header [2]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return webSocketFrame{}, 0, err
	}

	frame := webSocketFrame{
		fin:    header[0]&0x80 != 0,
		rsv:    header[0] & 0x70,
		opcode: header[0] & 0x0f,
		masked: header[1]&0x80 != 0,
	}

	payloadLength := uint64(header[1] & 0x7f)
	switch payloadLength {
	case 126:
		var extended uint16
		if err := binary.Read(reader, binary.BigEndian, &extended); err != nil {
			return webSocketFrame{}, 0, err
		}
		payloadLength = uint64(extended)
		if payloadLength < 126 {
			return webSocketFrame{}, 0, fmt.Errorf("WebSocket frame uses non-minimal 16-bit payload length")
		}
	case 127:
		var extended uint64
		if err := binary.Read(reader, binary.BigEndian, &extended); err != nil {
			return webSocketFrame{}, 0, err
		}
		payloadLength = extended
		if payloadLength < 0x10000 {
			return webSocketFrame{}, 0, fmt.Errorf("WebSocket frame uses non-minimal 64-bit payload length")
		}
		if payloadLength&(1<<63) != 0 {
			return webSocketFrame{}, 0, fmt.Errorf("WebSocket frame payload length uses reserved high bit")
		}
	}
	if err := validateWebSocketFrameHeader(frame, payloadLength); err != nil {
		return webSocketFrame{}, 0, err
	}
	if frame.masked {
		if _, err := io.ReadFull(reader, frame.maskKey[:]); err != nil {
			return webSocketFrame{}, 0, err
		}
	}
	return frame, payloadLength, nil
}

func readWebSocketPayload(reader io.Reader, frame *webSocketFrame, length uint64) error {
	if length > uint64(webSocketFrameLimit()) {
		return fmt.Errorf("WebSocket frame exceeds the capture limit")
	}
	frame.payload = make([]byte, length)
	if _, err := io.ReadFull(reader, frame.payload); err != nil {
		return err
	}
	if frame.masked {
		applyWebSocketMask(frame.payload, frame.maskKey)
	}
	return nil
}

func readWebSocketFrame(reader io.Reader) (webSocketFrame, error) {
	frame, length, err := readWebSocketHeader(reader)
	if err != nil {
		return webSocketFrame{}, err
	}
	err = readWebSocketPayload(reader, &frame, length)
	return frame, err
}

func writeWebSocketFrame(writer io.Writer, frame webSocketFrame, mask bool) error {
	firstByte := frame.rsv | (frame.opcode & 0x0f)
	if frame.fin {
		firstByte |= 0x80
	}

	payload := append([]byte(nil), frame.payload...)
	secondByte := byte(0)
	if mask {
		secondByte |= 0x80
	}

	length := len(payload)
	switch {
	case length < 126:
		if _, err := writer.Write([]byte{firstByte, secondByte | byte(length)}); err != nil {
			return err
		}
	case length <= 0xffff:
		if _, err := writer.Write([]byte{firstByte, secondByte | 126}); err != nil {
			return err
		}
		if err := binary.Write(writer, binary.BigEndian, uint16(length)); err != nil {
			return err
		}
	default:
		if _, err := writer.Write([]byte{firstByte, secondByte | 127}); err != nil {
			return err
		}
		if err := binary.Write(writer, binary.BigEndian, uint64(length)); err != nil {
			return err
		}
	}

	if mask {
		maskKey := frame.maskKey
		if maskKey == [4]byte{} {
			if _, err := rand.Read(maskKey[:]); err != nil {
				return err
			}
		}
		if _, err := writer.Write(maskKey[:]); err != nil {
			return err
		}
		applyWebSocketMask(payload, maskKey)
	}

	_, err := writer.Write(payload)
	return err
}

func writeWebSocketFrameLocked(writer io.Writer, writeMu *sync.Mutex, frame webSocketFrame, mask bool) error {
	if writeMu == nil {
		return writeWebSocketFrame(writer, frame, mask)
	}
	writeMu.Lock()
	defer writeMu.Unlock()
	return writeWebSocketFrame(writer, frame, mask)
}

func applyWebSocketMask(payload []byte, maskKey [4]byte) {
	for index := range payload {
		payload[index] ^= maskKey[index%4]
	}
}

func validateWebSocketFrameHeader(frame webSocketFrame, payloadLength uint64) error {
	if frame.rsv != 0 {
		return fmt.Errorf("WebSocket frame uses unsupported RSV bits")
	}
	switch {
	case isWebSocketDataOpcode(frame.opcode):
		return nil
	case isWebSocketControlOpcode(frame.opcode):
		if !frame.fin {
			return fmt.Errorf("WebSocket control frame is fragmented")
		}
		if payloadLength > 125 {
			return fmt.Errorf("WebSocket control frame payload %d exceeds 125 bytes", payloadLength)
		}
		if frame.opcode == 0x8 && payloadLength == 1 {
			return fmt.Errorf("WebSocket close frame payload is incomplete")
		}
		return nil
	default:
		return fmt.Errorf("unsupported WebSocket opcode 0x%x", frame.opcode)
	}
}

func isWebSocketDataOpcode(opcode byte) bool {
	return opcode == 0x0 || opcode == 0x1 || opcode == 0x2
}

func isWebSocketControlOpcode(opcode byte) bool {
	return opcode == 0x8 || opcode == 0x9 || opcode == 0xA
}

func isWebSocketInjectableOpcode(opcode byte) bool {
	return opcode == 0x1 || opcode == 0x2 || opcode == 0x8 || opcode == 0x9 || opcode == 0xA
}

func isValidWebSocketInjectablePayload(opcode byte, payload []byte) bool {
	if !isWebSocketControlOpcode(opcode) {
		return true
	}
	if len(payload) > 125 {
		return false
	}
	return opcode != 0x8 || len(payload) != 1
}
