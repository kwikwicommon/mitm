package mitm

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type streamBreakpointConfig struct {
	Enabled    bool                   `json:"enabled"`
	Conditions []streamBreakpointRule `json:"conditions"`
}

type streamBreakpointRule struct {
	ID        string `json:"id"`
	Enabled   *bool  `json:"enabled"`
	Protocol  string `json:"protocol,omitempty"`
	Direction string `json:"direction,omitempty"`
	Type      string `json:"type,omitempty"`
	SessionID string `json:"sessionId,omitempty"`
	Text      string `json:"textPattern,omitempty"`
	UseRegex  bool   `json:"useRegex,omitempty"`
	pattern   *regexp.Regexp
}

func (config *streamBreakpointConfig) compile() error {
	if len(config.Conditions) > 512 {
		return fmt.Errorf("stream breakpoint configuration exceeds 512 entries")
	}
	for i := range config.Conditions {
		rule := &config.Conditions[i]
		if len(rule.Text) > 4096 {
			return fmt.Errorf("stream breakpoint %d exceeds the pattern limit", i+1)
		}
		if rule.Text != "" && rule.UseRegex {
			rule.pattern, _ = regexp.Compile("(?im)" + rule.Text)
		}
	}
	return nil
}

func (config streamBreakpointConfig) match(requestID int64, phase, direction, text string, evaluate ApplicationPolicyEvaluator) (bool, string) {
	if !config.Enabled {
		return false, ""
	}
	if len(config.Conditions) == 0 {
		return true, ""
	}
	protocol := "sse"
	if phase == "websocket_frame" {
		protocol = "websocket"
	}
	for _, rule := range config.Conditions {
		if rule.Enabled != nil && !*rule.Enabled ||
			rule.Protocol != "" && !strings.EqualFold(rule.Protocol, protocol) ||
			rule.Direction != "" && rule.Direction != direction ||
			rule.Type != "" && rule.Type != phase ||
			rule.SessionID != "" && rule.SessionID != strconv.FormatInt(requestID, 10) {
			continue
		}
		if rule.Text == "" ||
			rule.UseRegex && rule.pattern != nil && rule.pattern.MatchString(text) ||
			!rule.UseRegex && strings.Contains(strings.ToLower(text), strings.ToLower(rule.Text)) {
			return true, rule.ID
		}
		if rule.UseRegex && rule.pattern == nil && evaluate != nil {
			result, err := evaluate(map[string]any{"operation": "streamRegex", "value": text, "pattern": rule.Text})
			if err == nil && result["matched"] == true {
				return true, rule.ID
			}
		}
	}
	return false, ""
}

type breakpointEvent struct {
	DecisionID    uint64    `json:"decisionId"`
	Phase         string    `json:"phase"`
	Deadline      time.Time `json:"deadline"`
	TimeoutAction string    `json:"timeoutAction"`
	RuleID        string    `json:"ruleId,omitempty"`
}

type breakpointCompletion struct {
	breakpointEvent
	PolicyRevision string `json:"policyRevision"`
	Action         string `json:"action"`
	Reason         string `json:"reason"`
}

type breakpointResolution struct {
	action Action
	reason string
}

type pendingBreakpoint struct {
	event      breakpointEvent
	consumer   *runtimeEventConsumer
	ctx        context.Context
	deadline   time.Time
	resolution chan breakpointResolution
}

var (
	nativeBreakpoints sync.Map
	breakpointCounter atomic.Uint64
)

func streamingContext(contexts []context.Context) context.Context {
	if len(contexts) != 0 && contexts[0] != nil {
		return contexts[0]
	}
	return context.Background()
}

func streamPolicyPreview(text, encoded string) string {
	if text != "" {
		return text
	}
	return encoded
}

func (program *publishedPolicy) hold(
	ctx context.Context,
	id int64,
	phase string,
	ruleID string,
	publish func(*breakpointEvent) bool,
) Action {
	if ctx.Err() != nil {
		return Action{Type: "drop"}
	}
	consumer := runtimeEventConsumerFromContext(ctx)
	timeout := time.Duration(program.config.BreakpointTimeoutMS) * time.Millisecond
	deadline := time.Now().Add(timeout)
	pending := &pendingBreakpoint{
		event: breakpointEvent{
			DecisionID: breakpointCounter.Add(1), Phase: phase, RuleID: ruleID,
			Deadline: deadline.UTC(), TimeoutAction: program.config.BreakpointTimeoutAction,
		},
		consumer:   consumer,
		ctx:        ctx,
		deadline:   deadline,
		resolution: make(chan breakpointResolution, 1),
	}
	if !registerBreakpoint(id, pending) {
		return Action{Type: "continue"}
	}
	if !publish(&pending.event) {
		finishBreakpoint(id, pending, Action{Type: "continue"}, "consumer_closed")
		return (<-pending.resolution).action
	}

	timer := time.NewTimer(time.Until(pending.deadline))
	defer timer.Stop()
	var resolved breakpointResolution
	select {
	case resolved = <-pending.resolution:
	case <-ctx.Done():
		finishBreakpoint(id, pending, Action{Type: "drop"}, "cancelled")
		resolved = <-pending.resolution
	case <-timer.C:
		finishBreakpoint(id, pending, Action{Type: pending.event.TimeoutAction}, "timeout")
		resolved = <-pending.resolution
	}
	completion := breakpointCompletion{
		breakpointEvent: pending.event, PolicyRevision: program.Revision,
		Action: resolved.action.Type, Reason: resolved.reason,
	}
	emitNativePolicyEventForConsumer(consumer, id, "pending_complete", completion)
	return resolved.action
}

func registerBreakpoint(id int64, pending *pendingBreakpoint) bool {
	eventSinkMu.RLock()
	defer eventSinkMu.RUnlock()
	if pending.consumer == nil || eventSink != pending.consumer {
		return false
	}
	_, exists := nativeBreakpoints.LoadOrStore(id, pending)
	return !exists
}

func finishBreakpoint(id int64, pending *pendingBreakpoint, action Action, reason string) bool {
	if !nativeBreakpoints.CompareAndDelete(id, pending) {
		return false
	}
	const submitted = "action"
	isSubmission := reason == submitted
	if isSubmission {
		switch {
		case pending.ctx.Err() != nil:
			action, reason = Action{Type: "drop"}, "cancelled"
		case !time.Now().Before(pending.deadline):
			action, reason = Action{Type: pending.event.TimeoutAction}, "timeout"
		}
	}
	pending.resolution <- breakpointResolution{action: action, reason: reason}
	return !isSubmission || reason == submitted
}

// ResolveBreakpoint accepts one decision for the original pending phase.
func ResolveBreakpoint(id int64, decisionID uint64, rawAction string) (bool, error) {
	value, exists := nativeBreakpoints.Load(id)
	if !exists {
		return false, nil
	}
	pending := value.(*pendingBreakpoint)
	if decisionID == 0 || pending.event.DecisionID != decisionID {
		return false, nil
	}
	var action Action
	if err := json.Unmarshal([]byte(rawAction), &action); err != nil {
		return false, err
	}
	switch action.Type {
	case "continue", "drop", "modify":
	case "mock":
		if pending.event.Phase != "request" {
			return false, fmt.Errorf("only a request breakpoint can return a mock response")
		}
	default:
		return false, fmt.Errorf("unsupported breakpoint action")
	}
	const maxBodyBytes = 5 << 20
	if len(action.Body) > maxBodyBytes || action.DelayMs < 0 || action.DelayMs > 60_000 {
		return false, fmt.Errorf("breakpoint edit exceeds the body or delay limit")
	}
	if action.BodyBase64 != "" {
		body := base64.NewDecoder(base64.StdEncoding, strings.NewReader(action.BodyBase64))
		size, err := io.Copy(io.Discard, io.LimitReader(body, maxBodyBytes+1))
		if err != nil {
			return false, fmt.Errorf("invalid encoded breakpoint body: %w", err)
		}
		if size > maxBodyBytes {
			return false, fmt.Errorf("breakpoint edit exceeds the body limit")
		}
	}
	eventSinkMu.RLock()
	defer eventSinkMu.RUnlock()
	if eventSink != pending.consumer {
		return false, nil
	}
	return finishBreakpoint(id, pending, action, "action"), nil
}

func releasePublishedBreakpoints(reason string) {
	releasePublishedBreakpointsForConsumer(nil, reason)
}

func releasePublishedBreakpointsForConsumer(consumer *runtimeEventConsumer, reason string) {
	nativeBreakpoints.Range(func(key, value any) bool {
		pending := value.(*pendingBreakpoint)
		if consumer == nil || pending.consumer == consumer {
			finishBreakpoint(key.(int64), pending, Action{Type: "continue"}, reason)
		}
		return true
	})
}
