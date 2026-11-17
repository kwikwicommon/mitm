package main

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kwikwicommon/uni_ai_base/agent"
	airuntime "github.com/kwikwicommon/uni_ai_base/runtime"
	"github.com/kwikwicommon/uni_ai_base/service"
)

func TestLiveDeepSeekUnifiedRun(t *testing.T) {
	apiKey := strings.TrimSpace(os.Getenv("FORCESNIFF_LIVE_AI_API_KEY"))
	if apiKey == "" {
		t.Skip("FORCESNIFF_LIVE_AI_API_KEY is not set")
	}
	model := strings.TrimSpace(os.Getenv("FORCESNIFF_LIVE_AI_MODEL"))
	if model == "" {
		model = "deepseek-v4-flash"
	}

	config := airuntime.ProviderConfig{
		ProviderType: "deepseek",
		Model:        model,
		APIBaseURL:   strings.TrimSpace(os.Getenv("FORCESNIFF_LIVE_AI_BASE_URL")),
		APIKey:       apiKey,
		TimeoutMs:    120000,
		MaxTokens:    64,
	}
	providerJSON, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}

	runService := service.New(agent.NoTools{})
	providerResultJSON, err := runService.TestProvider(
		context.Background(),
		string(providerJSON),
	)
	if err != nil {
		t.Fatal(err)
	}
	var providerResult struct {
		OK        bool   `json:"ok"`
		LatencyMs int64  `json:"latencyMs"`
		Message   string `json:"message"`
		ErrorCode string `json:"errorCode"`
	}
	if err := json.Unmarshal([]byte(providerResultJSON), &providerResult); err != nil {
		t.Fatal(err)
	}
	if !providerResult.OK {
		t.Fatalf(
			"provider test failed with code %q: %s",
			providerResult.ErrorCode,
			providerResult.Message,
		)
	}
	if providerResult.LatencyMs < 0 {
		t.Fatalf("provider latency is invalid: %d", providerResult.LatencyMs)
	}

	events := make(chan airuntime.Event, 128)
	runService.Init(func(raw string) {
		var event airuntime.Event
		if json.Unmarshal([]byte(raw), &event) == nil {
			events <- event
		}
	})

	const runID = "live-deepseek-unified-run"
	request := airuntime.RunRequest{
		RunID:    runID,
		Mode:     airuntime.ModeAsk,
		Task:     "sniff.chat",
		Provider: config,
		Input:    "Reply with one short sentence confirming the connection.",
		Policy: airuntime.PolicyPack{
			ReadOnly:        true,
			RequireApproval: false,
			Environment:     airuntime.EnvSnapshot,
			MaxTurns:        2,
		},
		Metadata: map[string]any{
			"providerId":        "live-deepseek",
			"contextSnapshotId": "live-context-snapshot",
		},
	}
	requestJSON, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if err := runService.StartRun(string(requestJSON)); err != nil {
		t.Fatal(err)
	}

	deadline := time.NewTimer(2 * time.Minute)
	defer deadline.Stop()
	var sawStarted bool
	var sawTextDelta bool
	var sawUsage bool
	for {
		select {
		case event := <-events:
			if event.RunID != runID {
				continue
			}
			switch event.Type {
			case airuntime.EventRunStarted:
				sawStarted = true
			case airuntime.EventTextDelta:
				sawTextDelta = sawTextDelta || strings.TrimSpace(event.Delta) != ""
			case airuntime.EventUsageUpdated:
				sawUsage = event.Usage != nil && event.Usage.TotalTokens > 0
			case airuntime.EventRunFailed:
				t.Fatalf("live run failed with code %q: %s", event.ErrorCode, event.Message)
			case airuntime.EventRunCancelled:
				t.Fatal("live run was cancelled")
			case airuntime.EventRunCompleted:
				result := event.Result
				if result == nil || strings.TrimSpace(result.Text) == "" {
					t.Fatal("live run returned an empty result")
				}
				if !sawStarted || !sawTextDelta || !sawUsage {
					t.Fatalf(
						"missing run events: started=%v textDelta=%v usage=%v",
						sawStarted,
						sawTextDelta,
						sawUsage,
					)
				}
				if result.Usage.TotalTokens <= 0 {
					t.Fatal("live run did not report token usage")
				}
				if result.LatencyMs <= 0 {
					t.Fatal("live run did not report latency")
				}
				if strings.TrimSpace(result.AuditID) == "" {
					t.Fatal("live run did not report an audit id")
				}
				if result.ContextSnapshotID != "live-context-snapshot" {
					t.Fatalf("unexpected context snapshot id: %q", result.ContextSnapshotID)
				}
				shutdownStarted := time.Now()
				runService.Shutdown()
				if time.Since(shutdownStarted) > 5*time.Second {
					t.Fatal("runtime shutdown did not drain promptly")
				}
				return
			}
		case <-deadline.C:
			runService.Shutdown()
			t.Fatal("timed out waiting for live run completion")
		}
	}
}
