package mitm

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"slices"
	"strings"

	"kwikwi/kwikwi_http_core_go/requesttransport"
)

type policyNetworkConfig struct {
	GatewayRules           json.RawMessage `json:"gatewayRules,omitempty"`
	SSLBypass              json.RawMessage `json:"sslBypass,omitempty"`
	UpstreamProxy          *string         `json:"upstreamProxy,omitempty"`
	UpstreamBypass         json.RawMessage `json:"upstreamBypass,omitempty"`
	Throttle               json.RawMessage `json:"throttle,omitempty"`
	DNSOverrides           json.RawMessage `json:"dnsOverrides,omitempty"`
	ReverseProxyRules      json.RawMessage `json:"reverseProxyRules,omitempty"`
	PortForwardRules       json.RawMessage `json:"portForwardRules,omitempty"`
	ClientCertificateRules json.RawMessage `json:"clientCertificateRules,omitempty"`
	WebSocketRules         json.RawMessage `json:"websocketRules,omitempty"`
	SSERules               json.RawMessage `json:"sseRules,omitempty"`
}

type publishedNetworkPolicy struct {
	gateway      []gatewayDomainRule
	sslBypass    []string
	upstream     string
	upstreamSkip []string
	engine       *TrafficPolicyEngine
	reverse      []ReverseProxyRule
	forwards     []PortForwardRule
	certificates []ClientCertificateRule
	websocket    []WebSocketFrameRule
	sse          []SSERewriteRule
}

func compilePublishedNetwork(config policyNetworkConfig) (publishedNetworkPolicy, error) {
	network := legacyNetworkPolicy()
	if current := activePolicy.Load(); current != nil {
		network = current.network
	}
	network.engine = network.engine.copyConfiguration()
	var err error
	if config.GatewayRules != nil {
		network.gateway, err = compileGatewayDomainRules(string(config.GatewayRules))
		if err != nil {
			return network, err
		}
	}
	if config.SSLBypass != nil {
		var domains []string
		if err := json.Unmarshal(config.SSLBypass, &domains); err != nil {
			return network, fmt.Errorf("invalid SSL bypass list: %w", err)
		}
		network.sslBypass = normalizeSSLBypassDomains(domains)
	}
	if config.UpstreamProxy != nil {
		network.upstream = strings.TrimSpace(*config.UpstreamProxy)
		if _, err := parsePublishedUpstream(network.upstream); err != nil {
			return network, err
		}
	}
	if config.UpstreamBypass != nil {
		var patterns []string
		if err := json.Unmarshal(config.UpstreamBypass, &patterns); err != nil {
			return network, fmt.Errorf("invalid upstream bypass list: %w", err)
		}
		network.upstreamSkip = normalizeUpstreamBypassPatterns(patterns)
	}
	if config.Throttle != nil {
		if err := network.engine.SetThrottleConfig(string(config.Throttle)); err != nil {
			return network, err
		}
	}
	if config.DNSOverrides != nil {
		if err := network.engine.SetDNSOverrides(string(config.DNSOverrides)); err != nil {
			return network, err
		}
	}
	if config.ReverseProxyRules != nil {
		network.reverse, err = compileReverseProxyRules(string(config.ReverseProxyRules))
		if err != nil {
			return network, err
		}
	}
	if config.PortForwardRules != nil {
		var forwards []PortForwardRule
		if err := json.Unmarshal(config.PortForwardRules, &forwards); err != nil {
			return network, fmt.Errorf("invalid port forwarding rules: %w", err)
		}
		if err := validatePublishedPortForwards(forwards); err != nil {
			return network, err
		}
		network.forwards = forwards
	}
	if config.ClientCertificateRules != nil {
		network.certificates, err = compileClientCertificateRules(string(config.ClientCertificateRules))
		if err != nil {
			return network, err
		}
	}
	if config.WebSocketRules != nil {
		network.websocket, err = compileWebSocketFrameRules(string(config.WebSocketRules))
		if err != nil {
			return network, err
		}
	}
	if config.SSERules != nil {
		var rules []SSERewriteRule
		if err := json.Unmarshal(config.SSERules, &rules); err != nil {
			return network, fmt.Errorf("invalid SSE rewrite rules: %w", err)
		}
		if err := validateSSERules(rules); err != nil {
			return network, err
		}
		network.sse = rules
	}
	return network, nil
}

func legacyNetworkPolicy() publishedNetworkPolicy {
	network := publishedNetworkPolicy{engine: trafficPolicyEngine}
	gatewayDomains.RLock()
	network.gateway = slices.Clone(gatewayDomains.rules)
	gatewayDomains.RUnlock()
	sslBypassMutex.RLock()
	network.sslBypass = slices.Clone(sslBypassList)
	sslBypassMutex.RUnlock()
	upstreamProxyMutex.RLock()
	network.upstream = upstreamProxyURL
	upstreamProxyMutex.RUnlock()
	network.upstreamSkip = currentUpstreamBypassPatterns()
	reverseProxyRulesMu.RLock()
	network.reverse = slices.Clone(reverseProxyRules)
	reverseProxyRulesMu.RUnlock()
	portForwardManager.mu.Lock()
	network.forwards = slices.Clone(portForwardRules)
	portForwardManager.mu.Unlock()
	clientCertificateRulesMu.RLock()
	network.certificates = slices.Clone(clientCertificateRules)
	clientCertificateRulesMu.RUnlock()
	webSocketFrameRulesMu.RLock()
	network.websocket = slices.Clone(webSocketFrameRules)
	webSocketFrameRulesMu.RUnlock()
	sseRewriteRulesMu.RLock()
	network.sse = slices.Clone(sseRewriteRules)
	sseRewriteRulesMu.RUnlock()
	return network
}

func (network publishedNetworkPolicy) identity() any {
	certificateContent := make([][][]byte, 0, len(network.certificates))
	for _, rule := range network.certificates {
		if rule.certificate != nil {
			certificateContent = append(certificateContent, rule.certificate.Certificate)
		}
	}
	return []any{network.gateway, network.sslBypass, network.upstream, network.upstreamSkip,
		network.engine.throttle, network.engine.dnsOverrides, network.reverse, network.forwards,
		network.certificates, certificateContent, network.websocket, network.sse}
}

func validatePublishedPortForwards(forwards []PortForwardRule) error {
	seen := make(map[string]bool, len(forwards))
	for index, rule := range forwards {
		if !rule.Enabled {
			continue
		}
		if !isValidTCPPort(rule.LocalPort) || !isValidTCPPort(rule.RemotePort) || strings.TrimSpace(rule.RemoteHost) == "" {
			return fmt.Errorf("invalid port forward at position %d", index+1)
		}
		host := strings.TrimSpace(rule.ListenHost)
		if host == "" {
			host = "127.0.0.1"
		}
		address := net.JoinHostPort(host, fmt.Sprint(rule.LocalPort))
		if seen[address] {
			return fmt.Errorf("duplicate port forward listener at position %d", index+1)
		}
		seen[address] = true
	}
	return nil
}

func deviceCaptureRuntime() bool {
	return runtime.GOOS == "ios" || runtime.GOOS == "android" || inProcessCapture.Load()
}

func (network publishedNetworkPolicy) activateListeners() error {
	if deviceCaptureRuntime() {
		return nil
	}
	return portForwardManager.reload(network.forwards)
}

func (engine *TrafficPolicyEngine) copyConfiguration() *TrafficPolicyEngine {
	engine.mu.RLock()
	defer engine.mu.RUnlock()
	next := NewTrafficPolicyEngine()
	next.throttle = engine.throttle
	next.throttle.OnlyHosts = slices.Clone(next.throttle.OnlyHosts)
	next.dnsOverrides = maps.Clone(engine.dnsOverrides)
	return next
}

func activeNetworkPolicy(ctx context.Context) *publishedNetworkPolicy {
	program := policyFromContext(ctx)
	if program == nil {
		program = activePolicy.Load()
	}
	if program == nil {
		return nil
	}
	return &program.network
}

func engineForContext(ctx context.Context) *TrafficPolicyEngine {
	if network := activeNetworkPolicy(ctx); network != nil {
		return network.engine
	}
	return trafficPolicyEngine
}

func gatewayRuleWithPolicy(ctx context.Context, host string) gatewayDomainRule {
	if network := activeNetworkPolicy(ctx); network != nil {
		return selectGatewayDomainRule(host, network.gateway)
	}
	return gatewayRuleFor(host)
}

func resolvePublishedClientCertificate(ctx context.Context, serverName string) (*tls.Certificate, error) {
	if network := activeNetworkPolicy(ctx); network != nil {
		return selectClientCertificate(serverName, network.certificates)
	}
	return resolveClientCertificate(serverName)
}

func externalProxyForRequest(req *http.Request) (*url.URL, error) {
	host := upstreamRequestHost(req)
	if network := activeNetworkPolicy(req.Context()); network != nil {
		if rule := selectGatewayDomainRule(host, network.gateway); rule.Action == "upstream" {
			return parsePublishedUpstream(rule.Upstream)
		}
		if hostBypassesUpstreamWithPatterns(host, network.upstreamSkip) {
			return nil, nil
		}
		return parsePublishedUpstream(network.upstream)
	}
	if rule := gatewayRuleFor(host); rule.Action == "upstream" {
		return url.Parse(rule.Upstream)
	}
	if raw := gatewayUpstreamURL(host); raw != "" && !hostBypassesUpstreamProxy(host) {
		return url.Parse(raw)
	}
	return nil, nil
}

func parsePublishedUpstream(value string) (*url.URL, error) {
	if value == "" {
		return nil, nil
	}
	proxy, err := url.Parse(value)
	if err != nil || proxy.Hostname() == "" || proxy.RawQuery != "" || proxy.Fragment != "" ||
		proxy.Path != "" && proxy.Path != "/" {
		return nil, fmt.Errorf("invalid upstream proxy address")
	}
	switch proxy.Scheme {
	case "http", "https", "socks5", "socks5h":
		return proxy, nil
	default:
		return nil, fmt.Errorf("unsupported upstream proxy scheme")
	}
}

// ResolveDebugRequestRoute applies the same existing network policy to a
// locally debugged request without changing the request or logical TLS host.
func ResolveDebugRequestRoute(request *http.Request, base requesttransport.Route) (requesttransport.Route, error) {
	if request == nil || request.URL == nil {
		return base, nil
	}
	program := activePolicy.Load()
	request = request.WithContext(contextWithPolicy(request.Context(), program))
	proxy, err := externalProxyForRequest(request)
	if err != nil {
		return base, err
	}
	if base.Proxy == nil {
		base.Proxy = proxy
	}
	if base.TLSConfig == nil || len(base.TLSConfig.Certificates) == 0 && base.TLSConfig.GetClientCertificate == nil {
		certificate, err := resolvePublishedClientCertificate(request.Context(), request.URL.Hostname())
		if err != nil {
			return base, err
		}
		if certificate != nil {
			if base.TLSConfig == nil {
				base.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
			} else {
				base.TLSConfig = base.TLSConfig.Clone()
			}
			base.TLSConfig.Certificates = nonNilCertificates(certificate)
		}
	}
	engine := engineForContext(request.Context())
	resolve := base.ResolveAddress
	base.ResolveAddress = func(ctx context.Context, address string) (string, error) {
		if resolve != nil {
			resolved, err := resolve(ctx, address)
			if err != nil || resolved != address && resolved != "" {
				return resolved, err
			}
		}
		return engine.ResolveDialAddress(address, nil).ResolvedAddress, nil
	}
	if base.DialContext == nil {
		base.DialContext = runtimeProxyGateway.dialGuardedTCP
	}
	return base, nil
}
