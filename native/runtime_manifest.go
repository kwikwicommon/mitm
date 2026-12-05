package mitm

import "encoding/json"

const (
	runtimeManifestVersion = 1
	runtimeVersion         = "1.3.0"
	runtimeABIVersion      = 4
)

type runtimeManifest struct {
	ManifestVersion int               `json:"manifestVersion"`
	Version         string            `json:"version"`
	ABI             int               `json:"abi"`
	Features        []string          `json:"features"`
	FeatureVersions map[string]int    `json:"featureVersions"`
	BodyLimits      runtimeBodyLimits `json:"bodyLimits"`
}

type runtimeBodyLimits struct {
	CapturedBodyPreviewBytes       int `json:"capturedBodyPreviewBytes"`
	GatewayBufferedRequestBodySize int `json:"gatewayBufferedRequestBodySize"`
	StreamLargeBodiesThreshold     int `json:"streamLargeBodiesThresholdBytes"`
	SSERewriteBodyBytes            int `json:"sseRewriteBodyBytes"`
	WebSocketFramePayloadBytes     int `json:"webSocketFramePayloadBytes"`
	WebSocketSessionPayloadBytes   int `json:"webSocketSessionPayloadBytes"`
	WebSocketSessionFrameCount     int `json:"webSocketSessionFrameCount"`
}

func RuntimeManifestJSON() string {
	features := []string{
		"request_callback",
		"response_callback",
		"callback_lifecycle",
		"resume_action",
		"body_preview_limit",
		"sse_rewrite_limit",
		"websocket_frame_policy",
		"websocket_send",
		"gateway_domain_rules",
		"published_policy",
		"captured_body_chunks",
		"throttle",
		"dns_override",
		"upstream_proxy",
		"reverse_proxy",
		"port_forward",
		"client_certificate",
		"routing_inspection",
		"capture_mode",
		"capture_mode_state",
		"http3_mitm",
		"http3_domain_downgrade",
		"mobile_tunnel_source",
		"mobile_http3_source",
		"process_bypass",
	}
	featureVersions := make(map[string]int, len(features))
	for _, feature := range features {
		featureVersions[feature] = 1
	}
	featureVersions["callback_lifecycle"] = 2

	manifest := runtimeManifest{
		ManifestVersion: runtimeManifestVersion,
		Version:         runtimeVersion,
		ABI:             runtimeABIVersion,
		Features:        features,
		FeatureVersions: featureVersions,
		BodyLimits: runtimeBodyLimits{
			CapturedBodyPreviewBytes:       maxCapturedBodyPreviewBytes,
			GatewayBufferedRequestBodySize: maxGatewayBufferedRequestBodySize,
			StreamLargeBodiesThreshold:     streamLargeBodiesThresholdBytes,
			SSERewriteBodyBytes:            maxSSERewriteBodyBytes,
			WebSocketFramePayloadBytes:     maxWebSocketFramePayloadBytes,
			WebSocketSessionPayloadBytes:   maxWebSocketSessionPayloadBytes,
			WebSocketSessionFrameCount:     maxWebSocketSessionFrameCount,
		},
	}

	encoded, err := json.Marshal(manifest)
	if err != nil {
		return `{"manifestVersion":1,"version":"1.3.0","abi":4,"features":[],"featureVersions":{}}`
	}
	return string(encoded)
}
