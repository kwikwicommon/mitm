package mitm

import (
	"context"
	"errors"
	"net/http"
)

var errThrottlePacketLoss = errors.New("simulated packet loss")

type ThrottleConfig struct {
	Enabled      bool     `json:"enabled"`
	Name         string   `json:"name,omitempty"`
	UploadKbps   int      `json:"uploadKbps,omitempty"`
	DownloadKbps int      `json:"downloadKbps,omitempty"`
	LatencyMs    int      `json:"latencyMs,omitempty"`
	JitterMs     int      `json:"jitterMs,omitempty"`
	PacketLoss   float64  `json:"packetLoss,omitempty"`
	OnlyHosts    []string `json:"onlyHosts,omitempty"`
}

func SetThrottleConfig(configJSON string) error {
	return trafficPolicyEngine.SetThrottleConfig(configJSON)
}

func currentThrottleConfig() ThrottleConfig {
	return trafficPolicyEngine.CurrentThrottleConfig()
}

func applyRequestThrottle(requestSize int, trace *TrafficPolicyTrace, host string) error {
	return trafficPolicyEngine.ApplyRequestThrottle(requestSize, trace, host)
}

func applyRequestThrottleWithContext(ctx context.Context, requestSize int, trace *TrafficPolicyTrace, host string) error {
	return engineForContext(ctx).ApplyRequestThrottleWithContext(ctx, requestSize, trace, host)
}

func applyResponseThrottle(resp *http.Response, trace *TrafficPolicyTrace, host string) error {
	return trafficPolicyEngine.ApplyResponseThrottle(resp, trace, host)
}

func applyResponseThrottleWithContext(ctx context.Context, resp *http.Response, trace *TrafficPolicyTrace, host string) error {
	return engineForContext(ctx).ApplyResponseThrottleWithContext(ctx, resp, trace, host)
}

func applyWebSocketThrottle(direction string, payloadSize int, host string) error {
	return trafficPolicyEngine.ApplyWebSocketThrottle(direction, payloadSize, host)
}

func applyWebSocketThrottleWithContext(ctx context.Context, direction string, payloadSize int, host string) error {
	return engineForContext(ctx).ApplyWebSocketThrottleWithContext(ctx, direction, payloadSize, host)
}
