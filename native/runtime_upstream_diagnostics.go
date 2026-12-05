package mitm

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"syscall"

	mitmproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

const forcesniffUpstreamFailureHeader = "X-ForceSniff-Upstream-Failure"

type upstreamFailureEvidence struct {
	Stage     string `json:"stage"`
	Code      string `json:"code"`
	Direction string `json:"direction"`
}

var upstreamFailureKey = func() (key [32]byte) {
	_, _ = rand.Read(key[:])
	return key
}()

func upstreamFailureAt(stage, code string) upstreamFailureEvidence {
	return upstreamFailureEvidence{Stage: stage, Code: code, Direction: "upstream"}
}

func classifyUpstreamFailure(err error) upstreamFailureEvidence {
	var dns *net.DNSError
	if errors.As(err, &dns) {
		if dns.IsTimeout {
			return upstreamFailureAt("dns", "timeout")
		}
		return upstreamFailureAt("dns", "dns_resolution")
	}

	var trust *tls.CertificateVerificationError
	var untrusted x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var hostname x509.HostnameError
	if errors.As(err, &trust) || errors.As(err, &untrusted) ||
		errors.As(err, &invalid) || errors.As(err, &hostname) {
		return upstreamFailureAt("tls", "certificate_validation")
	}

	text := strings.ToLower(err.Error())
	var alert tls.AlertError
	var record tls.RecordHeaderError
	if strings.Contains(text, "tls handshake timeout") {
		return upstreamFailureAt("tls", "timeout")
	}
	if errors.As(err, &alert) || errors.As(err, &record) ||
		strings.Contains(text, "tls: handshake failure") ||
		strings.Contains(text, "remote error: tls:") {
		return upstreamFailureAt("tls", "tls_handshake")
	}
	if errors.Is(err, context.Canceled) {
		return upstreamFailureAt("unknown", "cancelled")
	}

	var operation *net.OpError
	if errors.As(err, &operation) && (operation.Op == "dial" || operation.Op == "connect") {
		if operation.Timeout() {
			return upstreamFailureAt("tcp", "timeout")
		}
		if errors.Is(err, syscall.ECONNREFUSED) {
			return upstreamFailureAt("tcp", "connection_refused")
		}
		return upstreamFailureAt("tcp", "network_error")
	}
	var transport net.Error
	if errors.Is(err, context.DeadlineExceeded) ||
		(errors.As(err, &transport) && transport.Timeout()) {
		return upstreamFailureAt("unknown", "timeout")
	}
	return upstreamFailureAt("unknown", "network_error")
}

func upstreamFailureSignature(id int64, payload string) []byte {
	mac := hmac.New(sha256.New, upstreamFailureKey[:])
	_, _ = fmt.Fprintf(mac, "%d:%s", id, payload)
	return mac.Sum(nil)
}

func setUpstreamFailureHeader(header http.Header, id int64, err error) {
	if id <= 0 {
		return
	}
	failure := classifyUpstreamFailure(err)
	payload := failure.Stage + ":" + failure.Code
	proof := base64.RawURLEncoding.EncodeToString(upstreamFailureSignature(id, payload))
	header.Set(forcesniffUpstreamFailureHeader, payload+"."+proof)
}

func clearUpstreamFailureHeader(header http.Header) {
	for name := range header {
		if strings.EqualFold(name, forcesniffUpstreamFailureHeader) {
			delete(header, name)
		}
	}
}

func takeUpstreamFailure(response *mitmproxy.Response, id int64) *upstreamFailureEvidence {
	wire := response.Header.Get(forcesniffUpstreamFailureHeader)
	clearUpstreamFailureHeader(response.Header)
	clearUpstreamFailureHeader(response.Trailer)
	if response.StatusCode != http.StatusBadGateway || id <= 0 || len(wire) > 100 {
		return nil
	}
	payload, proof, ok := strings.Cut(wire, ".")
	if !ok {
		return nil
	}
	signature, err := base64.RawURLEncoding.DecodeString(proof)
	if err != nil || !hmac.Equal(signature, upstreamFailureSignature(id, payload)) {
		return nil
	}
	stage, code, ok := strings.Cut(payload, ":")
	if !ok {
		return nil
	}
	failure := upstreamFailureAt(stage, code)
	return &failure
}

func attachUpstreamFailure(
	provenance map[string]any,
	failure *upstreamFailureEvidence,
) map[string]any {
	if failure == nil {
		return provenance
	}
	if provenance == nil {
		provenance = make(map[string]any)
	}
	provenance["transportFailure"] = *failure
	return provenance
}
