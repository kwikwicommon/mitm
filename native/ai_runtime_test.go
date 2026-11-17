package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/kwikwicommon/uni_ai_base/agent"
	airuntime "github.com/kwikwicommon/uni_ai_base/runtime"
)

func TestTrafficToolRegistryIsReadOnly(t *testing.T) {
	tools := (trafficToolProvider{}).Tools(nil)
	if len(tools) != 10 {
		t.Fatalf("expected 10 traffic tools, got %d", len(tools))
	}
	forbidden := map[string]bool{
		"apply_rule":            true,
		"start_replay":          true,
		"publish_share":         true,
		"change_network_policy": true,
		"export_data":           true,
		"sync_team_repository":  true,
		"install_certificate":   true,
		"change_system_proxy":   true,
		"send_live_request":     true,
		"delete_request":        true,
	}
	for _, tool := range tools {
		if !tool.ReadOnly {
			t.Fatalf("tool %s is not read-only", tool.Name)
		}
		if forbidden[tool.Name] {
			t.Fatalf("forbidden side-effect tool registered: %s", tool.Name)
		}
	}
}

func TestTrafficToolResultRemainsValidJSONWhenTruncated(t *testing.T) {
	large := strings.Repeat("x", maxToolResultBytes*2)
	outcome, err := (trafficToolProvider{}).Execute(
		context.Background(),
		agent.ToolInvocation{
			ToolName:  "get_request_context",
			Arguments: map[string]any{"requestId": "request-1"},
			ContextBlocks: []airuntime.ContextBlock{
				{
					Kind: "sniff.request_ledger",
					Data: map[string]any{
						"requests": []any{
							map[string]any{"id": "request-1", "body": large},
						},
					},
				},
			},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if !outcome.Truncated {
		t.Fatal("expected the result to be truncated")
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(outcome.Content), &decoded); err != nil {
		t.Fatalf("truncated result is not valid JSON: %v", err)
	}
	if decoded["truncated"] != true {
		t.Fatalf("truncation envelope missing: %#v", decoded)
	}
	if len(outcome.Content) > maxToolResultBytes {
		t.Fatalf("truncated result exceeds limit: %d", len(outcome.Content))
	}
}

func TestTrafficToolResultStaysWithinLimitWithEscapedContent(t *testing.T) {
	large := strings.Repeat("\\\"\n", maxToolResultBytes)
	encoded, truncated, err := encodeToolResult(map[string]any{"body": large})
	if err != nil {
		t.Fatal(err)
	}
	if !truncated {
		t.Fatal("expected the result to be truncated")
	}
	if len(encoded) > maxToolResultBytes {
		t.Fatalf("truncated result exceeds limit: %d", len(encoded))
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("truncated result is not valid JSON: %v", err)
	}
}

func TestSearchRequestsUsesFieldsAndTimeRange(t *testing.T) {
	blocks := map[string]any{
		"sniff.request_ledger": map[string]any{
			"requests": []any{
				map[string]any{"id": "one", "host": "api.example.com", "method": "GET", "statusCode": 500, "timestamp": "2026-01-01T10:00:00Z"},
				map[string]any{"id": "two", "host": "other.example.com", "method": "POST", "statusCode": 200, "timestamp": "2026-01-01T11:00:00Z"},
			},
		},
	}
	result := searchRequests(blocks, map[string]any{
		"host":      "api.example.com",
		"status":    "500",
		"startTime": "2026-01-01T09:00:00Z",
		"endTime":   "2026-01-01T10:30:00Z",
	})
	if len(result) != 1 {
		t.Fatalf("expected one match, got %d", len(result))
	}
}

func TestErrorContextIncludesContractViolations(t *testing.T) {
	outcome, err := (trafficToolProvider{}).Execute(
		context.Background(),
		agent.ToolInvocation{
			ToolName:  "get_error_context",
			Arguments: map[string]any{"requestId": "request-1"},
			ContextBlocks: []airuntime.ContextBlock{
				{
					Kind: "sniff.request_ledger",
					Data: map[string]any{"requests": []any{
						map[string]any{"id": "request-1", "error": "timeout"},
					}},
				},
				{
					Kind: "sniff.contract",
					Data: map[string]any{
						"requestId":  "request-1",
						"violations": []any{"missing field"},
					},
				},
			},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(outcome.Content), &decoded); err != nil {
		t.Fatal(err)
	}
	contract, ok := decoded["contract"].(map[string]any)
	if !ok || contract["requestId"] != "request-1" {
		t.Fatalf("contract context missing: %#v", decoded)
	}
}
