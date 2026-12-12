package mitm

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/andybalholm/brotli"
)

// ApplicationPolicyEvaluator is the host's shared rule evaluator.
type ApplicationPolicyEvaluator func(map[string]any) (map[string]any, error)

type publishedPolicyConfig struct {
	SchemaVersion           int                    `json:"schemaVersion"`
	RuleAssets              map[string]any         `json:"ruleAssets"`
	MappingOptions          map[string]any         `json:"mappingOptions"`
	BreakpointTimeoutMS     int                    `json:"breakpointTimeoutMs"`
	BreakpointTimeoutAction string                 `json:"breakpointTimeoutAction"`
	StreamBreakpoints       streamBreakpointConfig `json:"streamBreakpoints"`
	Network                 policyNetworkConfig    `json:"network"`
}

type PolicyActivation struct {
	Revision    string    `json:"revision"`
	ActivatedAt time.Time `json:"activatedAt"`
}

type publishedPolicy struct {
	PolicyActivation
	config        publishedPolicyConfig
	evaluate      ApplicationPolicyEvaluator
	network       publishedNetworkPolicy
	transports    policyTransportPool
	requestRules  bool
	responseRules bool
}

var (
	policyPublishMu sync.Mutex
	activePolicy    atomic.Pointer[publishedPolicy]
	policyByRequest sync.Map
)

type policyContextKey struct{}

func contextWithPolicy(ctx context.Context, program *publishedPolicy) context.Context {
	if program == nil {
		return ctx
	}
	return context.WithValue(ctx, policyContextKey{}, program)
}

func policyFromContext(ctx context.Context) *publishedPolicy {
	if ctx != nil {
		if policy, ok := ctx.Value(policyContextKey{}).(*publishedPolicy); ok {
			return policy
		}
	}
	return nil
}

func policyForRequest(id int64) *publishedPolicy {
	head, _ := policyByRequest.Load(id)
	program, _ := head.(*publishedPolicy)
	return program
}

// PublishPolicy validates one complete activation before exposing it to new
// flows. Existing flows retain the program they captured at ingress.
func PublishPolicy(raw string, evaluate ApplicationPolicyEvaluator) (PolicyActivation, error) {
	if evaluate == nil {
		return PolicyActivation{}, fmt.Errorf("missing proxy policy evaluator")
	}
	return PublishCompiledPolicy(raw, func(map[string]any) ApplicationPolicyEvaluator { return evaluate })
}

func PublishCompiledPolicy(raw string, compile func(map[string]any) ApplicationPolicyEvaluator) (PolicyActivation, error) {
	var config publishedPolicyConfig
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return PolicyActivation{}, fmt.Errorf("invalid proxy policy: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return PolicyActivation{}, fmt.Errorf("invalid trailing data in proxy policy")
	}
	if config.SchemaVersion != 1 || config.RuleAssets == nil || compile == nil {
		return PolicyActivation{}, fmt.Errorf("proxy policy requires schema version 1 and rule assets")
	}
	if config.BreakpointTimeoutMS == 0 {
		config.BreakpointTimeoutMS = int(pendingActionTimeout.Milliseconds())
	}
	if config.BreakpointTimeoutMS < 1 || config.BreakpointTimeoutMS > 120_000 {
		return PolicyActivation{}, fmt.Errorf("breakpoint timeout must be between 1 and 120000 milliseconds")
	}
	if config.BreakpointTimeoutAction == "" {
		config.BreakpointTimeoutAction = "continue"
	}
	if config.BreakpointTimeoutAction != "continue" && config.BreakpointTimeoutAction != "drop" {
		return PolicyActivation{}, fmt.Errorf("unsupported breakpoint timeout action")
	}
	for _, key := range []string{"rewriteRules", "mappingRules", "scripts", "flowScripts", "breakpoints"} {
		if raw, exists := config.RuleAssets[key]; exists && raw != nil {
			rules, ok := raw.([]any)
			if !ok {
				return PolicyActivation{}, fmt.Errorf("rule assets %s must be a list", key)
			}
			for _, row := range rules {
				if _, ok := row.(map[string]any); !ok {
					return PolicyActivation{}, fmt.Errorf("rule assets %s must contain objects", key)
				}
			}
		}
	}
	if err := config.StreamBreakpoints.compile(); err != nil {
		return PolicyActivation{}, err
	}
	delete(config.RuleAssets, "exportedAt")
	evaluate := compile(config.RuleAssets)
	if evaluate == nil {
		return PolicyActivation{}, fmt.Errorf("could not compile proxy policy")
	}
	policyPublishMu.Lock()
	defer policyPublishMu.Unlock()
	return activatePolicy(config, evaluate)
}

// PatchPublishedNetwork preserves individual network updates made by older
// callers while activating each update through the same policy boundary.
func PatchPublishedNetwork(field string, raw json.RawMessage) (bool, error) {
	if field == "" {
		return false, nil
	}
	policyPublishMu.Lock()
	defer policyPublishMu.Unlock()
	current := activePolicy.Load()
	if current == nil {
		return false, nil
	}
	config := current.config
	data, err := json.Marshal(config.Network)
	if err != nil {
		return true, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return true, err
	}
	fields[field] = raw
	data, err = json.Marshal(fields)
	if err != nil {
		return true, err
	}
	config.Network = policyNetworkConfig{}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config.Network); err != nil {
		return true, err
	}
	_, err = activatePolicy(config, current.evaluate)
	return true, err
}

func activatePolicy(config publishedPolicyConfig, evaluate ApplicationPolicyEvaluator) (PolicyActivation, error) {
	network, err := compilePublishedNetwork(config.Network)
	if err != nil {
		return PolicyActivation{}, err
	}
	encoded, err := json.Marshal([]any{
		config.SchemaVersion, config.RuleAssets, config.MappingOptions, config.BreakpointTimeoutMS,
		config.BreakpointTimeoutAction, config.StreamBreakpoints, network.identity(),
	})
	if err != nil {
		return PolicyActivation{}, err
	}
	digest := sha256.Sum256(encoded)
	revision := hex.EncodeToString(digest[:])
	if err := network.activateListeners(); err != nil {
		return PolicyActivation{}, err
	}
	if current := activePolicy.Load(); current != nil && current.Revision == revision {
		return current.PolicyActivation, nil
	}
	program := &publishedPolicy{
		PolicyActivation: PolicyActivation{Revision: revision, ActivatedAt: time.Now().UTC()},
		config:           config,
		evaluate:         evaluate,
		network:          network,
	}
	program.requestRules, program.responseRules = activeApplicationRules(config.RuleAssets)
	previous := activePolicy.Swap(program)
	if previous != nil {
		previous.transports.retire()
	}
	return program.PolicyActivation, nil
}

func activeApplicationRules(bundle map[string]any) (request, response bool) {
	request, _ = bundle["globalBreakpointEnabled"].(bool)
	if breakpoints, _ := bundle["breakpoints"].([]any); request && len(breakpoints) != 0 {
		response = true
	}
	for _, key := range []string{"scripts", "mappingRules", "rewriteRules"} {
		rows, _ := bundle[key].([]any)
		for _, row := range rows {
			rule := row.(map[string]any)
			if rule["enabled"] == false || rule["isEnabled"] == false {
				continue
			}
			if key == "scripts" && rule["phase"] == "response" {
				response = true
				continue
			}
			request = true
			if key == "rewriteRules" {
				action, _ := rule["action"].(map[string]any)
				response = response || action["response"] != nil
			}
		}
	}
	return request, response
}

type policyEventMetadata struct {
	PolicyRevision  string           `json:"policyRevision,omitempty"`
	PolicyReport    map[string]any   `json:"policyReport,omitempty"`
	ScriptExecution map[string]any   `json:"scriptExecution,omitempty"`
	ScriptLogs      any              `json:"scriptLogs,omitempty"`
	Breakpoint      *breakpointEvent `json:"breakpoint,omitempty"`
}

type applicationDecision struct {
	event        policyEventMetadata
	action       Action
	breakpoint   bool
	breakpointID string
}

type policyRequestSnapshot struct {
	request              map[string]any
	requestTextComplete  bool
	responseTextComplete bool
}

func (program *publishedPolicy) decide(snapshot policyRequestSnapshot, phase string, mutable, bodyWritable bool) applicationDecision {
	decision := applicationDecision{event: policyEventMetadata{PolicyRevision: program.Revision}, action: Action{Type: "continue"}}
	if phase == "request" && !program.requestRules || phase == "response" && !program.responseRules {
		return decision
	}
	supported := map[string]any{"state": "supported"}
	runtime := map[string]any{
		"runtimeId": "forcesniff-native", "kind": "native", "nativeRuntimeSupported": true,
		"capturedAt":   program.ActivatedAt,
		"capabilities": map[string]any{"native": supported, "script": supported, "mapping": supported, "directRule": supported, "breakpoint": supported},
	}
	output, err := program.evaluate(map[string]any{
		"ruleAssets": program.config.RuleAssets, "request": snapshot.request, "runtime": runtime,
		"phase": phase, "responseMutable": mutable, "responseBodyWritable": bodyWritable,
		"responseObserve": phase == "response" && !mutable,
		"requestTextComplete": snapshot.requestTextComplete,
		"responseTextComplete": snapshot.responseTextComplete,
		"mappingOptions": program.config.MappingOptions,
	})
	if err != nil {
		decision.event.PolicyReport = map[string]any{
			"policyRevision": program.Revision, "decisionComplete": false, "runtimeCapability": runtime,
			"errors": []string{err.Error()},
		}
		return decision
	}
	report, _ := output["report"].(map[string]any)
	decision.event.PolicyReport = maps.Clone(report)
	if decision.event.PolicyReport != nil {
		decision.event.PolicyReport["policyRevision"] = program.Revision
		limitPolicyActionReport(decision.event.PolicyReport)
	}
	decision.event.ScriptExecution, _ = output["scriptExecution"].(map[string]any)
	decision.event.ScriptLogs = decision.event.ScriptExecution["logs"]
	final, _ := report["finalAction"].(map[string]any)
	action, _ := final["nativeAction"].(map[string]any)
	decision.breakpoint = final["sourceStage"] == "breakpoint"
	decision.breakpointID, _ = action["breakpointId"].(string)
	if phase == "response" {
		action, _ = output["responseAction"].(map[string]any)
	}
	if action != nil && (!decision.breakpoint || phase == "response") {
		if encoded, encodeErr := json.Marshal(action); encodeErr == nil {
			_ = json.Unmarshal(encoded, &decision.action)
		}
	}
	return decision
}

func limitPolicyActionReport(report map[string]any) {
	report["expectedNativeAction"] = summarizePolicyAction(report["expectedNativeAction"])
	if final, ok := report["finalAction"].(map[string]any); ok {
		summary := maps.Clone(final)
		summary["nativeAction"] = summarizePolicyAction(summary["nativeAction"])
		report["finalAction"] = summary
	}
	if stages, ok := report["stageResults"].([]map[string]any); ok {
		summaries := make([]map[string]any, len(stages))
		for i, stage := range stages {
			summaries[i] = maps.Clone(stage)
			if action, exists := stage["expectedAction"]; exists {
				summaries[i]["expectedAction"] = summarizePolicyAction(action)
			}
		}
		report["stageResults"] = summaries
	}
}

func summarizePolicyAction(value any) any {
	action, ok := value.(map[string]any)
	if !ok {
		return value
	}
	summary := maps.Clone(action)
	if body, ok := action["body"].(string); ok {
		summary["bodyBytes"] = len(body)
		delete(summary, "body")
	}
	if body, ok := action["bodyBase64"].(string); ok {
		summary["bodyBytes"] = len(body) * 3 / 4
		delete(summary, "bodyBase64")
	}
	return summary
}

func requestPolicyView(data RequestData, body []byte) policyRequestSnapshot {
	preview, complete := policyBodyText(body, data.ContentEncoding, capturePreviewLimit())
	return policyRequestSnapshot{
		requestTextComplete: complete && !data.BodyTruncated && !data.RequestBodyReadOnly && data.BodySize <= len(body),
		request: map[string]any{
			"id": strconv.FormatInt(data.ID, 10), "method": data.Method, "url": data.URL,
			"host": data.Host, "path": data.Path, "query": data.Query,
			"clientAddress": data.ClientAddress, "protocol": data.Protocol,
			"requestHeaderBag": map[string]any{"entries": policyHeaderEntries(data.HeaderEntries)},
			"requestBody":      map[string]any{"decodedTextPreview": preview},
		},
	}
}

func responsePolicyView(snapshot policyRequestSnapshot, data ResponseData, body []byte, writable bool) policyRequestSnapshot {
	input := maps.Clone(snapshot.request)
	if input == nil {
		input = map[string]any{"id": strconv.FormatInt(data.RequestID, 10)}
	}
	limit := capturePreviewLimit()
	if writable {
		limit = 5 << 20
	}
	text, complete := policyBodyText(body, data.ContentEncoding, limit)
	input["statusCode"] = data.StatusCode
	input["responseHeaderBag"] = map[string]any{"entries": policyHeaderEntries(data.HeaderEntries)}
	input["responseBody"] = map[string]any{"decodedTextPreview": text}
	snapshot.request = input
	snapshot.responseTextComplete = complete && (writable || !data.BodyTruncated)
	return snapshot
}

func policyHeaderEntries(entries []HeaderEntry) []any {
	result := make([]any, 0, len(entries))
	for _, header := range entries {
		result = append(result, map[string]any{"name": header.Name, "value": header.Value})
	}
	return result
}

func policyBodyText(body []byte, encoding string, limit int) (string, bool) {
	if len(body) == 0 {
		return "", true
	}
	var source io.Reader = bytes.NewReader(body)
	switch strings.TrimSpace(strings.ToLower(encoding)) {
	case "gzip":
		reader, err := gzip.NewReader(source)
		if err != nil {
			return "", false
		}
		defer reader.Close()
		source = reader
	case "deflate":
		reader, err := zlib.NewReader(source)
		if err != nil {
			return "", false
		}
		defer reader.Close()
		source = reader
	case "br":
		source = brotli.NewReader(source)
	case "", "identity":
	default:
		return "", false
	}
	decoded, err := io.ReadAll(io.LimitReader(source, int64(limit)+1))
	if err != nil || !utf8.Valid(decoded) {
		return "", false
	}
	if len(decoded) > limit {
		preview := decoded[:limit]
		for !utf8.Valid(preview) {
			preview = preview[:len(preview)-1]
		}
		return string(preview), false
	}
	return string(decoded), true
}

func policyForGatewayRequest(req *http.Request) *publishedPolicy {
	if policy := policyFromContext(req.Context()); policy != nil {
		return policy
	}
	if id := requestIDFromHeader(req.Header.Get(forcesniffRequestIDHeader)); id != 0 {
		if policy := policyForRequest(id); policy != nil {
			return policy
		}
	}
	return activePolicy.Load()
}
