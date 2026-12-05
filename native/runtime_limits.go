package mitm

const (
	maxCapturedBodyPreviewBytes       = 1024 * 1024
	maxGatewayBufferedRequestBodySize = 16 * 1024 * 1024
	streamLargeBodiesThresholdBytes   = 10 * 1024 * 1024
	maxSSERewriteBodyBytes            = 1024 * 1024
	maxWebSocketFramePayloadBytes     = 1024 * 1024
	maxWebSocketSessionPayloadBytes   = 64 * 1024 * 1024
	maxWebSocketSessionFrameCount     = 100000
)

const (
	mobileBodyPreviewBytes    = 64 << 10
	mobileGatewayBodyBytes    = 256 << 10
	mobileSSEBodyBytes        = 64 << 10
	mobileWebSocketFrameBytes = 128 << 10
)

func capturePreviewLimit() int {
	if inProcessCapture.Load() {
		return mobileBodyPreviewBytes
	}
	return maxCapturedBodyPreviewBytes
}

func gatewayBodyLimit() int {
	if inProcessCapture.Load() {
		return mobileGatewayBodyBytes
	}
	return maxGatewayBufferedRequestBodySize
}

func sseBodyLimit() int {
	if inProcessCapture.Load() {
		return mobileSSEBodyBytes
	}
	return maxSSERewriteBodyBytes
}

func webSocketFrameLimit() int {
	if inProcessCapture.Load() {
		return mobileWebSocketFrameBytes
	}
	return maxWebSocketFramePayloadBytes
}
