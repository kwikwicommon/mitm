package main

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/cloudwego/eino/schema"
	"github.com/kwikwicommon/uni_ai_base/agent"
	airuntime "github.com/kwikwicommon/uni_ai_base/runtime"
	"github.com/kwikwicommon/uni_ai_base/service"
)

const maxToolResultBytes = 64 * 1024

type trafficToolProvider struct{}

func (trafficToolProvider) Tools(map[string]any) []agent.ToolDefinition {
	stringParameter := func(description string) *schema.ParameterInfo {
		return &schema.ParameterInfo{Type: schema.String, Desc: description}
	}
	return []agent.ToolDefinition{
		{Name: "get_request_context", Description: "Read one sanitized Captured Request context by request id.", Parameters: map[string]*schema.ParameterInfo{"requestId": stringParameter("Captured Request id")}, ReadOnly: true},
		{Name: "get_response_context", Description: "Read sanitized response status, headers, preview and timing.", Parameters: map[string]*schema.ParameterInfo{"requestId": stringParameter("Captured Request id")}, ReadOnly: true},
		{Name: "search_requests", Description: "Search the sanitized Request Ledger by host, path, method, status, error, time range or keyword.", Parameters: map[string]*schema.ParameterInfo{"host": stringParameter("Host substring"), "path": stringParameter("Path substring"), "method": stringParameter("HTTP method"), "status": stringParameter("HTTP status"), "error": stringParameter("Error substring"), "startTime": stringParameter("Inclusive RFC3339 lower bound"), "endTime": stringParameter("Inclusive RFC3339 upper bound"), "keyword": stringParameter("General keyword")}, ReadOnly: true},
		{Name: "summarize_capture_session", Description: "Read the sanitized Capture Session aggregate.", ReadOnly: true},
		{Name: "get_timing_waterfall", Description: "Read sanitized request timing data.", Parameters: map[string]*schema.ParameterInfo{"requestId": stringParameter("Captured Request id")}, ReadOnly: true},
		{Name: "get_error_context", Description: "Read capture, policy, contract and runtime error summaries.", Parameters: map[string]*schema.ParameterInfo{"requestId": stringParameter("Captured Request id")}, ReadOnly: true},
		{Name: "get_contract_context", Description: "Read sanitized Contract mismatch context.", Parameters: map[string]*schema.ParameterInfo{"requestId": stringParameter("Captured Request id")}, ReadOnly: true},
		{Name: "get_traffic_policy_trace", Description: "Read sanitized Traffic Policy trace.", Parameters: map[string]*schema.ParameterInfo{"requestId": stringParameter("Captured Request id")}, ReadOnly: true},
		{Name: "get_stream_session_summary", Description: "Read sanitized WebSocket, SSE, gRPC or protobuf summary.", Parameters: map[string]*schema.ParameterInfo{"requestId": stringParameter("Captured Request id")}, ReadOnly: true},
		{Name: "get_rule_assets_summary", Description: "Read sanitized Rule Assets counts and capabilities.", ReadOnly: true},
	}
}

func (trafficToolProvider) Execute(_ context.Context, invocation agent.ToolInvocation) (agent.ToolOutcome, error) {
	blocks := blockIndex(invocation.ContextBlocks)
	requestID := stringArgument(invocation.Arguments, "requestId")
	var value any
	var summary string
	switch invocation.ToolName {
	case "get_request_context":
		value = findRequest(blocks, requestID)
		summary = "Loaded Captured Request context"
	case "get_response_context":
		value = selectKeys(findRequest(blocks, requestID), "id", "statusCode", "responseHeaders", "responseBodyAnalysis", "timing", "durationMs", "error")
		summary = "Loaded response context"
	case "search_requests":
		value = searchRequests(blocks, invocation.Arguments)
		summary = "Searched Request Ledger"
	case "summarize_capture_session":
		value = blocks["sniff.capture_session"]
		summary = "Loaded Capture Session summary"
	case "get_timing_waterfall":
		value = selectKeys(findRequest(blocks, requestID), "id", "url", "timing", "durationMs")
		summary = "Loaded timing waterfall"
	case "get_error_context":
		value = selectKeys(findRequest(blocks, requestID), "id", "error", "trafficPolicy", "ruleExecutionTrace")
		if errorContext, ok := value.(map[string]any); ok {
			errorContext["contract"] = requestScopedBlock(blocks, "sniff.contract", requestID)
		}
		summary = "Loaded error context"
	case "get_contract_context":
		value = requestScopedBlock(blocks, "sniff.contract", requestID)
		summary = "Loaded Contract context"
	case "get_traffic_policy_trace":
		value = selectKeys(findRequest(blocks, requestID), "id", "trafficPolicy", "ruleExecutionTrace")
		summary = "Loaded Traffic Policy trace"
	case "get_stream_session_summary":
		value = requestScopedBlock(blocks, "sniff.stream_session", requestID)
		if value == nil {
			value = selectKeys(findRequest(blocks, requestID), "id", "webSocket", "protocol", "protocolVersion")
		}
		summary = "Loaded Stream Session summary"
	case "get_rule_assets_summary":
		value = blocks["sniff.rule_assets"]
		summary = "Loaded Rule Assets summary"
	default:
		return agent.ToolOutcome{}, fmt.Errorf("unsupported traffic tool: %s", invocation.ToolName)
	}
	if value == nil {
		return agent.ToolOutcome{Content: `{"found":false}`, Summary: summary, IsError: true}, nil
	}
	rowCount := 1
	if values, ok := value.([]any); ok {
		rowCount = len(values)
	}
	encoded, truncated, err := encodeToolResult(value)
	if err != nil {
		return agent.ToolOutcome{}, err
	}
	return agent.ToolOutcome{Content: string(encoded), Summary: summary, RowCount: rowCount, Truncated: truncated}, nil
}

func encodeToolResult(value any) ([]byte, bool, error) {
	encoded, err := json.Marshal(value)
	if err != nil || len(encoded) <= maxToolResultBytes {
		return encoded, false, err
	}
	previewLimit := maxToolResultBytes / 4
	envelope := map[string]any{
		"truncated":  true,
		"preview":    string(encoded[:previewLimit]),
		"totalBytes": len(encoded),
	}
	compacted, err := json.Marshal(envelope)
	for err == nil && len(compacted) > maxToolResultBytes && previewLimit > 0 {
		previewLimit /= 2
		envelope["preview"] = string(encoded[:previewLimit])
		compacted, err = json.Marshal(envelope)
	}
	return compacted, true, err
}

func blockIndex(blocks []airuntime.ContextBlock) map[string]any {
	indexed := make(map[string]any, len(blocks))
	for _, block := range blocks {
		if existing, ok := indexed[block.Kind]; ok {
			values, list := existing.([]any)
			if !list {
				values = []any{existing}
			}
			indexed[block.Kind] = append(values, block.Data)
		} else {
			indexed[block.Kind] = block.Data
		}
	}
	return indexed
}

var (
	aiServiceMu sync.Mutex
	aiService   = service.New(trafficToolProvider{})
)

func resetAIService() {
	aiServiceMu.Lock()
	defer aiServiceMu.Unlock()
	aiService.Shutdown()
	aiService = service.New(trafficToolProvider{})
}

func stringArgument(arguments map[string]any, key string) string {
	value, _ := arguments[key].(string)
	return strings.TrimSpace(value)
}

func selectKeys(source map[string]any, keys ...string) map[string]any {
	if source == nil {
		return nil
	}
	selected := map[string]any{}
	for _, key := range keys {
		if value, ok := source[key]; ok {
			selected[key] = value
		}
	}
	return selected
}

func findRequest(blocks map[string]any, requestID string) map[string]any {
	ledger, _ := blocks["sniff.request_ledger"].(map[string]any)
	requests, _ := ledger["requests"].([]any)
	for _, raw := range requests {
		request, _ := raw.(map[string]any)
		id, _ := request["id"].(string)
		if requestID == "" || id == requestID {
			return request
		}
	}
	return nil
}

func requestScopedBlock(blocks map[string]any, kind, requestID string) any {
	raw := blocks[kind]
	items, ok := raw.([]any)
	if !ok {
		return raw
	}
	for _, item := range items {
		value, _ := item.(map[string]any)
		if requestID == "" || value["requestId"] == requestID {
			return value
		}
	}
	return nil
}

func searchRequests(blocks map[string]any, arguments map[string]any) []any {
	ledger, _ := blocks["sniff.request_ledger"].(map[string]any)
	requests, _ := ledger["requests"].([]any)
	result := make([]any, 0, len(requests))
	for _, raw := range requests {
		request, _ := raw.(map[string]any)
		if requestMatches(request, arguments) {
			result = append(result, selectKeys(request, "id", "method", "url", "host", "path", "statusCode", "durationMs", "timestamp", "error"))
		}
	}
	sort.SliceStable(result, func(i, j int) bool { return fmt.Sprint(result[i]) < fmt.Sprint(result[j]) })
	if len(result) > 100 {
		result = result[:100]
	}
	return result
}

func requestMatches(request map[string]any, arguments map[string]any) bool {
	fieldFilters := map[string]string{
		"host":   "host",
		"path":   "path",
		"method": "method",
		"status": "statusCode",
		"error":  "error",
	}
	for argument, field := range fieldFilters {
		needle := strings.ToLower(stringArgument(arguments, argument))
		value := strings.ToLower(fmt.Sprint(request[field]))
		if needle != "" && !strings.Contains(value, needle) {
			return false
		}
	}
	timestamp := fmt.Sprint(request["timestamp"])
	if start := stringArgument(arguments, "startTime"); start != "" && timestamp < start {
		return false
	}
	if end := stringArgument(arguments, "endTime"); end != "" && timestamp > end {
		return false
	}
	if keyword := strings.ToLower(stringArgument(arguments, "keyword")); keyword != "" {
		encoded, _ := json.Marshal(request)
		if !strings.Contains(strings.ToLower(string(encoded)), keyword) {
			return false
		}
	}
	return true
}
