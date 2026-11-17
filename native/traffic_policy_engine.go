package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

var trafficPolicyEngine = NewTrafficPolicyEngine()

type trafficPolicyTraceContextKey struct{}

type TrafficPolicyEngine struct {
	mu           sync.RWMutex
	throttle     ThrottleConfig
	dnsOverrides map[string]string
	randomMu     sync.Mutex
	random       *rand.Rand
}

type TrafficPolicyTrace struct {
	mu     sync.Mutex
	result TrafficPolicyExecutionResult
}

type TrafficPolicyExecutionResult struct {
	Throttle    *TrafficPolicyThrottleResult    `json:"throttle,omitempty"`
	DNSOverride *TrafficPolicyDNSOverrideResult `json:"dnsOverride,omitempty"`
	Failures    []TrafficPolicyFailure          `json:"failures,omitempty"`
}

type TrafficPolicyThrottleResult struct {
	ProfileName         string  `json:"profileName,omitempty"`
	UploadKbps          int     `json:"uploadKbps,omitempty"`
	DownloadKbps        int     `json:"downloadKbps,omitempty"`
	LatencyMs           int     `json:"latencyMs,omitempty"`
	JitterMs            int     `json:"jitterMs,omitempty"`
	PacketLoss          float64 `json:"packetLoss,omitempty"`
	UploadBytes         int64   `json:"uploadBytes,omitempty"`
	DownloadBytes       int64   `json:"downloadBytes,omitempty"`
	UploadDelayMs       int64   `json:"uploadDelayMs,omitempty"`
	DownloadDelayMs     int64   `json:"downloadDelayMs,omitempty"`
	RequestApplied      bool    `json:"requestApplied,omitempty"`
	ResponseApplied     bool    `json:"responseApplied,omitempty"`
	Streamed            bool    `json:"streamed,omitempty"`
	PacketLossTriggered bool    `json:"packetLossTriggered,omitempty"`
}

type TrafficPolicyDNSOverrideResult struct {
	Host            string `json:"host,omitempty"`
	OriginalAddress string `json:"originalAddress,omitempty"`
	ResolvedAddress string `json:"resolvedAddress,omitempty"`
	OverrideIP      string `json:"overrideIp,omitempty"`
	Applied         bool   `json:"applied,omitempty"`
}

type TrafficPolicyFailure struct {
	Stage  string `json:"stage"`
	Reason string `json:"reason"`
}

type trafficPolicyResolvedAddress struct {
	OriginalAddress string
	ResolvedAddress string
	ServerName      string
	Host            string
	OverrideIP      string
	Applied         bool
}

type throttledReadCloser struct {
	io.ReadCloser
	ctx            context.Context
	trace          *TrafficPolicyTrace
	bandwidthKbps  int
	recordProgress bool
	resultTemplate TrafficPolicyThrottleResult
}

func NewTrafficPolicyEngine() *TrafficPolicyEngine {
	return &TrafficPolicyEngine{
		dnsOverrides: make(map[string]string),
		random:       rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

func newTrafficPolicyTrace() *TrafficPolicyTrace {
	return &TrafficPolicyTrace{}
}

func withTrafficPolicyTrace(ctx context.Context, trace *TrafficPolicyTrace) context.Context {
	if trace == nil {
		return ctx
	}
	return context.WithValue(ctx, trafficPolicyTraceContextKey{}, trace)
}

func trafficPolicyTraceFromContext(ctx context.Context) *TrafficPolicyTrace {
	if ctx == nil {
		return nil
	}
	trace, _ := ctx.Value(trafficPolicyTraceContextKey{}).(*TrafficPolicyTrace)
	return trace
}

func (e *TrafficPolicyEngine) SetThrottleConfig(configJSON string) error {
	nextConfig := ThrottleConfig{}
	if strings.TrimSpace(configJSON) != "" {
		if err := json.Unmarshal([]byte(configJSON), &nextConfig); err != nil {
			return err
		}
	}
	sanitized, err := sanitizeThrottleConfig(nextConfig)
	if err != nil {
		return err
	}

	e.mu.Lock()
	e.throttle = sanitized
	e.mu.Unlock()
	return nil
}

func (e *TrafficPolicyEngine) CurrentThrottleConfig() ThrottleConfig {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.throttle
}

func (e *TrafficPolicyEngine) SetDNSOverrides(overridesJSON string) error {
	nextOverrides := map[string]string{}
	if strings.TrimSpace(overridesJSON) != "" {
		if err := json.Unmarshal([]byte(overridesJSON), &nextOverrides); err != nil {
			return err
		}
	}

	normalized := make(map[string]string, len(nextOverrides))
	for host, ip := range nextOverrides {
		normalizedIP := strings.TrimSpace(ip)
		if strings.TrimSpace(host) == "" || normalizedIP == "" {
			continue
		}
		normalizedHost, err := normalizeHostPattern(host)
		if err != nil {
			return err
		}
		if normalizedHost == "" {
			continue
		}
		parsedIP := net.ParseIP(normalizedIP)
		if parsedIP == nil {
			return fmt.Errorf("invalid DNS override IP for host %q: %q", normalizedHost, normalizedIP)
		}
		normalized[normalizedHost] = parsedIP.String()
	}

	e.mu.Lock()
	e.dnsOverrides = normalized
	e.mu.Unlock()
	return nil
}

func (e *TrafficPolicyEngine) LookupDNSOverride(host string) string {
	normalizedHost := normalizeDNSOverrideHost(host)
	if normalizedHost == "" {
		return ""
	}

	e.mu.RLock()
	defer e.mu.RUnlock()

	if ip, ok := e.dnsOverrides[normalizedHost]; ok {
		return ip
	}
	if net.ParseIP(normalizedHost) != nil {
		return ""
	}
	for parent := dnsParentDomain(normalizedHost); parent != ""; parent = dnsParentDomain(parent) {
		pattern := "*." + parent
		ip, ok := e.dnsOverrides[pattern]
		if !ok || !matchHostPattern(normalizedHost, pattern) {
			continue
		}
		return ip
	}
	return ""
}

func (e *TrafficPolicyEngine) ResolveDialAddress(address string, trace *TrafficPolicyTrace) trafficPolicyResolvedAddress {
	result := trafficPolicyResolvedAddress{
		OriginalAddress: address,
		ResolvedAddress: address,
		ServerName:      address,
	}

	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return result
	}

	result.Host = normalizeDNSOverrideHost(host)
	result.ServerName = host
	overrideIP := e.LookupDNSOverride(host)
	if overrideIP == "" {
		return result
	}

	result.OverrideIP = overrideIP
	result.ResolvedAddress = net.JoinHostPort(overrideIP, port)
	result.Applied = true
	if trace != nil {
		trace.recordDNSOverride(result)
	}
	return result
}

func (e *TrafficPolicyEngine) ApplyRequestThrottle(requestSize int, trace *TrafficPolicyTrace, host string) error {
	return e.ApplyRequestThrottleWithContext(context.Background(), requestSize, trace, host)
}

func (e *TrafficPolicyEngine) ApplyRequestThrottleWithContext(
	ctx context.Context,
	requestSize int,
	trace *TrafficPolicyTrace,
	host string,
) error {
	config := e.CurrentThrottleConfig()
	if !config.Enabled || !throttleAppliesToHost(config, host) {
		return nil
	}
	if requestSize < 0 {
		requestSize = 0
	}

	result := throttleResultFromConfig(config)
	result.RequestApplied = true
	result.UploadBytes = int64(requestSize)

	if e.shouldSimulatePacketLoss(config) {
		result.PacketLossTriggered = true
		if trace != nil {
			trace.recordThrottleResult(result)
			trace.recordFailure("request", "simulated packet loss during request upload")
		}
		return fmt.Errorf("%w during request upload", errThrottlePacketLoss)
	}

	delay := e.throttleLatencyDuration(config) + throttleBandwidthDuration(int64(requestSize), config.UploadKbps)
	result.UploadDelayMs = delay.Milliseconds()
	if trace != nil {
		trace.recordThrottleResult(result)
	}
	if err := sleepIfPositive(ctx, delay); err != nil {
		if trace != nil {
			trace.recordFailure("request", fmt.Sprintf("request throttle interrupted: %v", err))
		}
		return err
	}
	return nil
}

func (e *TrafficPolicyEngine) ApplyResponseThrottle(resp *http.Response, trace *TrafficPolicyTrace, host string) error {
	return e.ApplyResponseThrottleWithContext(context.Background(), resp, trace, host)
}

func (e *TrafficPolicyEngine) ApplyResponseThrottleWithContext(
	ctx context.Context,
	resp *http.Response,
	trace *TrafficPolicyTrace,
	host string,
) error {
	config := e.CurrentThrottleConfig()
	if !config.Enabled || resp == nil || resp.Body == nil || !throttleAppliesToHost(config, host) {
		return nil
	}

	result := throttleResultFromConfig(config)
	result.ResponseApplied = true
	result.Streamed = resp.ContentLength < 0 || isSSEResponse(resp.Header)
	if resp.ContentLength > 0 {
		result.DownloadBytes = resp.ContentLength
	}

	if e.shouldSimulatePacketLoss(config) {
		result.PacketLossTriggered = true
		if trace != nil {
			trace.recordThrottleResult(result)
			trace.recordFailure("response", "simulated packet loss during response download")
		}
		return fmt.Errorf("%w during response download", errThrottlePacketLoss)
	}

	latencyDelay := e.throttleLatencyDuration(config)
	bandwidthDelay := time.Duration(0)
	if resp.ContentLength > 0 {
		bandwidthDelay = throttleBandwidthDuration(resp.ContentLength, config.DownloadKbps)
	}
	result.DownloadDelayMs = (latencyDelay + bandwidthDelay).Milliseconds()
	if trace != nil {
		trace.recordThrottleResult(result)
	}

	if err := sleepIfPositive(ctx, latencyDelay); err != nil {
		if trace != nil {
			trace.recordFailure("response", fmt.Sprintf("response throttle interrupted: %v", err))
		}
		return err
	}
	if config.DownloadKbps > 0 || result.Streamed {
		resp.Body = &throttledReadCloser{
			ReadCloser:     resp.Body,
			ctx:            normalizeContext(ctx),
			trace:          trace,
			bandwidthKbps:  config.DownloadKbps,
			recordProgress: result.Streamed && resp.ContentLength <= 0,
			resultTemplate: throttleResultFromConfig(config),
		}
	}
	return nil
}

func (e *TrafficPolicyEngine) ApplyWebSocketThrottle(direction string, payloadSize int, host string) error {
	return e.ApplyWebSocketThrottleWithContext(context.Background(), direction, payloadSize, host)
}

func (e *TrafficPolicyEngine) ApplyWebSocketThrottleWithContext(
	ctx context.Context,
	direction string,
	payloadSize int,
	host string,
) error {
	config := e.CurrentThrottleConfig()
	if !config.Enabled || !throttleAppliesToHost(config, host) {
		return nil
	}
	if e.shouldSimulatePacketLoss(config) {
		return errThrottlePacketLoss
	}

	if payloadSize < 0 {
		payloadSize = 0
	}
	delay := e.throttleLatencyDuration(config)
	bandwidthKbps := config.DownloadKbps
	if direction == webSocketDirectionClientToServer {
		bandwidthKbps = config.UploadKbps
	}
	delay += throttleBandwidthDuration(int64(payloadSize), bandwidthKbps)
	return sleepIfPositive(ctx, delay)
}

func (t *TrafficPolicyTrace) Snapshot() TrafficPolicyExecutionResult {
	if t == nil {
		return TrafficPolicyExecutionResult{}
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	result := TrafficPolicyExecutionResult{
		Throttle:    cloneThrottleResult(t.result.Throttle),
		DNSOverride: cloneDNSOverrideResult(t.result.DNSOverride),
		Failures:    append([]TrafficPolicyFailure(nil), t.result.Failures...),
	}
	return result
}

func (t *TrafficPolicyTrace) recordThrottleResult(next TrafficPolicyThrottleResult) {
	t.mu.Lock()
	defer t.mu.Unlock()

	current := t.result.Throttle
	if current == nil {
		t.result.Throttle = &next
		return
	}

	if next.ProfileName != "" {
		current.ProfileName = next.ProfileName
	}
	if next.UploadKbps > 0 {
		current.UploadKbps = next.UploadKbps
	}
	if next.DownloadKbps > 0 {
		current.DownloadKbps = next.DownloadKbps
	}
	if next.LatencyMs > 0 {
		current.LatencyMs = next.LatencyMs
	}
	if next.JitterMs > 0 {
		current.JitterMs = next.JitterMs
	}
	if next.PacketLoss > 0 {
		current.PacketLoss = next.PacketLoss
	}
	current.UploadBytes += next.UploadBytes
	current.DownloadBytes += next.DownloadBytes
	current.UploadDelayMs += next.UploadDelayMs
	current.DownloadDelayMs += next.DownloadDelayMs
	current.RequestApplied = current.RequestApplied || next.RequestApplied
	current.ResponseApplied = current.ResponseApplied || next.ResponseApplied
	current.Streamed = current.Streamed || next.Streamed
	current.PacketLossTriggered = current.PacketLossTriggered || next.PacketLossTriggered
}

func (t *TrafficPolicyTrace) recordDNSOverride(resolved trafficPolicyResolvedAddress) {
	t.mu.Lock()
	defer t.mu.Unlock()

	t.result.DNSOverride = &TrafficPolicyDNSOverrideResult{
		Host:            resolved.Host,
		OriginalAddress: resolved.OriginalAddress,
		ResolvedAddress: resolved.ResolvedAddress,
		OverrideIP:      resolved.OverrideIP,
		Applied:         resolved.Applied,
	}
}

func (t *TrafficPolicyTrace) recordFailure(stage string, reason string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.result.Failures = append(t.result.Failures, TrafficPolicyFailure{Stage: stage, Reason: reason})
}

func (r TrafficPolicyExecutionResult) IsEmpty() bool {
	return r.Throttle == nil && r.DNSOverride == nil && len(r.Failures) == 0
}

func (r TrafficPolicyExecutionResult) HeaderValue() string {
	if r.IsEmpty() {
		return ""
	}

	payload, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	return string(payload)
}

func ParseTrafficPolicyExecutionResult(value string) *TrafficPolicyExecutionResult {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return nil
	}

	var result TrafficPolicyExecutionResult
	if err := json.Unmarshal([]byte(trimmed), &result); err != nil {
		return nil
	}
	if result.IsEmpty() {
		return nil
	}
	return &result
}

func sanitizeThrottleConfig(config ThrottleConfig) (ThrottleConfig, error) {
	if config.UploadKbps < 0 {
		config.UploadKbps = 0
	}
	if config.DownloadKbps < 0 {
		config.DownloadKbps = 0
	}
	if config.LatencyMs < 0 {
		config.LatencyMs = 0
	}
	if config.JitterMs < 0 {
		config.JitterMs = 0
	}
	if config.PacketLoss < 0 {
		config.PacketLoss = 0
	}
	if config.PacketLoss > 100 {
		config.PacketLoss = 100
	}
	onlyHosts, err := normalizeOnlyHosts(config.OnlyHosts)
	if err != nil {
		return ThrottleConfig{}, err
	}
	config.OnlyHosts = onlyHosts
	return config, nil
}

func normalizeOnlyHosts(hosts []string) ([]string, error) {
	if len(hosts) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(hosts))
	normalized := make([]string, 0, len(hosts))
	for _, host := range hosts {
		pattern, err := normalizeHostPattern(host)
		if err != nil {
			return nil, err
		}
		if pattern == "" {
			continue
		}
		if _, exists := seen[pattern]; exists {
			continue
		}
		seen[pattern] = struct{}{}
		normalized = append(normalized, pattern)
	}
	if len(normalized) == 0 {
		return nil, nil
	}
	return normalized, nil
}

// normalizeHostPattern accepts an exact host or one leading "*.suffix".
// The wildcard marker is removed before port splitting so "*" is not treated
// as part of the host.
func normalizeHostPattern(pattern string) (string, error) {
	trimmed := strings.TrimSpace(pattern)
	if trimmed == "" {
		return "", nil
	}

	wildcard := false
	body := trimmed
	if strings.HasPrefix(trimmed, "*.") {
		wildcard = true
		body = strings.TrimSpace(trimmed[2:])
		if body == "" || strings.Contains(body, "*") {
			return "", fmt.Errorf("illegal host pattern %q", trimmed)
		}
	} else if strings.Contains(trimmed, "*") {
		return "", fmt.Errorf("illegal host pattern %q", trimmed)
	}

	normalized := normalizeDNSOverrideHost(body)
	if strings.Contains(normalized, "*") {
		return "", fmt.Errorf("illegal host pattern %q", trimmed)
	}
	if normalized == "" {
		if wildcard {
			return "", fmt.Errorf("illegal host pattern %q", trimmed)
		}
		return "", nil
	}
	if wildcard {
		return "*." + normalized, nil
	}
	return normalized, nil
}

// matchHostPattern reports whether host matches an exact host or a leading
// "*.suffix" pattern. "*.example.com" matches "a.example.com" and
// "a.b.example.com", and does not match "example.com" or "notexample.com".
func matchHostPattern(host, pattern string) bool {
	normalizedHost := normalizeDNSOverrideHost(host)
	if normalizedHost == "" {
		return false
	}
	normalizedPattern, err := normalizeHostPattern(pattern)
	if err != nil || normalizedPattern == "" {
		return false
	}
	if suffix, ok := strings.CutPrefix(normalizedPattern, "*."); ok {
		if suffix == "" || normalizedHost == suffix {
			return false
		}
		return strings.HasSuffix(normalizedHost, "."+suffix)
	}
	return normalizedHost == normalizedPattern
}

func throttleAppliesToHost(config ThrottleConfig, host string) bool {
	if len(config.OnlyHosts) == 0 {
		return true
	}
	for _, pattern := range config.OnlyHosts {
		if matchHostPattern(host, pattern) {
			return true
		}
	}
	return false
}

func dnsParentDomain(host string) string {
	dot := strings.IndexByte(host, '.')
	if dot < 0 || dot+1 >= len(host) {
		return ""
	}
	return host[dot+1:]
}

func throttleResultFromConfig(config ThrottleConfig) TrafficPolicyThrottleResult {
	return TrafficPolicyThrottleResult{
		ProfileName:  config.Name,
		UploadKbps:   config.UploadKbps,
		DownloadKbps: config.DownloadKbps,
		LatencyMs:    config.LatencyMs,
		JitterMs:     config.JitterMs,
		PacketLoss:   config.PacketLoss,
	}
}

func (e *TrafficPolicyEngine) shouldSimulatePacketLoss(config ThrottleConfig) bool {
	if config.PacketLoss <= 0 {
		return false
	}
	if config.PacketLoss >= 100 {
		return true
	}
	e.randomMu.Lock()
	defer e.randomMu.Unlock()
	if e.random == nil {
		e.random = rand.New(rand.NewSource(time.Now().UnixNano()))
	}
	return e.random.Float64()*100 < config.PacketLoss
}

func (e *TrafficPolicyEngine) throttleLatencyDuration(config ThrottleConfig) time.Duration {
	latencyMs := config.LatencyMs
	if config.JitterMs > 0 {
		e.randomMu.Lock()
		if e.random == nil {
			e.random = rand.New(rand.NewSource(time.Now().UnixNano()))
		}
		latencyMs += e.random.Intn(config.JitterMs + 1)
		e.randomMu.Unlock()
	}
	if latencyMs <= 0 {
		return 0
	}
	return time.Duration(latencyMs) * time.Millisecond
}

func throttleBandwidthDuration(sizeBytes int64, kbps int) time.Duration {
	if sizeBytes <= 0 || kbps <= 0 {
		return 0
	}
	seconds := (float64(sizeBytes) * 8) / (float64(kbps) * 1000)
	if seconds <= 0 {
		return 0
	}
	duration := seconds * float64(time.Second)
	maxDuration := float64(time.Duration(1<<63 - 1))
	if duration >= maxDuration {
		return time.Duration(1<<63 - 1)
	}
	return time.Duration(duration)
}

func sleepIfPositive(ctx context.Context, delay time.Duration) error {
	ctx = normalizeContext(ctx)
	if err := ctx.Err(); err != nil {
		return err
	}
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r *throttledReadCloser) Read(p []byte) (int, error) {
	if err := normalizeContext(r.ctx).Err(); err != nil {
		if r.trace != nil {
			r.trace.recordFailure("response", fmt.Sprintf("response throttle interrupted: %v", err))
		}
		return 0, err
	}
	n, err := r.ReadCloser.Read(p)
	if n > 0 {
		delay := throttleBandwidthDuration(int64(n), r.bandwidthKbps)
		if r.recordProgress && r.trace != nil {
			progress := r.resultTemplate
			progress.ResponseApplied = true
			progress.Streamed = true
			progress.DownloadBytes = int64(n)
			progress.DownloadDelayMs = delay.Milliseconds()
			r.trace.recordThrottleResult(progress)
		}
		if sleepErr := sleepIfPositive(r.ctx, delay); sleepErr != nil {
			if r.trace != nil {
				r.trace.recordFailure("response", fmt.Sprintf("response throttle interrupted: %v", sleepErr))
			}
			return n, sleepErr
		}
	}
	return n, err
}

func normalizeContext(ctx context.Context) context.Context {
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func cloneThrottleResult(result *TrafficPolicyThrottleResult) *TrafficPolicyThrottleResult {
	if result == nil {
		return nil
	}
	cloned := *result
	return &cloned
}

func cloneDNSOverrideResult(result *TrafficPolicyDNSOverrideResult) *TrafficPolicyDNSOverrideResult {
	if result == nil {
		return nil
	}
	cloned := *result
	return &cloned
}

func setResponseTrafficPolicyHeader(header http.Header, trace *TrafficPolicyTrace) {
	if header == nil || trace == nil {
		return
	}
	result := trace.Snapshot()
	if result.IsEmpty() {
		return
	}
	header.Set(forcesniffTrafficPolicyHeader, result.HeaderValue())
}

func popTrafficPolicyHeader(header http.Header) *TrafficPolicyExecutionResult {
	if header == nil {
		return nil
	}
	result := ParseTrafficPolicyExecutionResult(header.Get(forcesniffTrafficPolicyHeader))
	header.Del(forcesniffTrafficPolicyHeader)
	return result
}

func resetTrafficPolicyEngineForTest() {
	trafficPolicyEngine = NewTrafficPolicyEngine()
}
