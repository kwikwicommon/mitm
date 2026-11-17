package main

const (
	maxCapturedBodyPreviewBytes       = 1024 * 1024
	maxGatewayBufferedRequestBodySize = 16 * 1024 * 1024
	streamLargeBodiesThresholdBytes   = 10 * 1024 * 1024
	maxSSERewriteBodyBytes            = 1024 * 1024
	maxWebSocketFramePayloadBytes     = 1024 * 1024
	maxWebSocketSessionPayloadBytes   = 64 * 1024 * 1024
	maxWebSocketSessionFrameCount     = 100000
)
