package mitm

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"strings"
)

type RoutingInspectionIssue struct {
	Code     string   `json:"code"`
	Severity string   `json:"severity"`
	Message  string   `json:"message"`
	RuleIDs  []string `json:"ruleIds"`
}

func normalizeReverseProxyRule(rule ReverseProxyRule) ReverseProxyRule {
	rule.MatchHost = normalizeDNSOverrideHost(rule.MatchHost)
	rule.MatchScheme = strings.ToLower(strings.TrimSpace(rule.MatchScheme))
	rule.MatchPathPrefix = strings.TrimSpace(rule.MatchPathPrefix)
	if rule.MatchPathPrefix != "" && !unsafeRoutingPath(rule.MatchPathPrefix) {
		rule.MatchPathPrefix = path.Clean("/" + strings.TrimPrefix(rule.MatchPathPrefix, "/"))
	}
	rule.TargetURL = strings.TrimSpace(rule.TargetURL)
	return rule
}

func unsafeRoutingPath(value string) bool {
	for _, segment := range strings.Split(value, "/") {
		if segment == ".." {
			return true
		}
	}
	return false
}

func routingPathContains(prefix, value string) bool {
	prefix = strings.TrimSuffix(prefix, "/")
	return prefix == "" || value == prefix || strings.HasPrefix(value, prefix+"/")
}

func matchesReverseProxyRoute(rule ReverseProxyRule, target *url.URL) bool {
	if target == nil {
		return false
	}
	return (rule.MatchHost == "" || strings.EqualFold(rule.MatchHost, target.Hostname())) &&
		(rule.MatchScheme == "" || strings.EqualFold(rule.MatchScheme, target.Scheme)) &&
		routingPathContains(rule.MatchPathPrefix, target.Path)
}

func reverseProxyRoutesOverlap(left, right ReverseProxyRule) bool {
	if left.MatchHost != "" && right.MatchHost != "" && left.MatchHost != right.MatchHost {
		return false
	}
	if left.MatchScheme != "" && right.MatchScheme != "" && left.MatchScheme != right.MatchScheme {
		return false
	}
	return routingPathContains(left.MatchPathPrefix, right.MatchPathPrefix) ||
		routingPathContains(right.MatchPathPrefix, left.MatchPathPrefix)
}

func inspectReverseProxyRules(rules []ReverseProxyRule) []RoutingInspectionIssue {
	issues := make([]RoutingInspectionIssue, 0)
	add := func(code, severity, message string, ids ...string) {
		issues = append(issues, RoutingInspectionIssue{code, severity, message, ids})
	}
	for index, raw := range rules {
		left := normalizeReverseProxyRule(raw)
		if left.LocalEntry && (left.MatchHost != "127.0.0.1" ||
			left.MatchScheme != "http" || !strings.HasPrefix(left.MatchPathPrefix, "/__forcesniff/") ||
			strings.Trim(left.MatchPathPrefix, "/") == "__forcesniff") {
			add("reverse_proxy_invalid_local_entry", "error",
				"Local reverse proxy entries require 127.0.0.1, HTTP, and a path under /__forcesniff/.", left.ID)
		}
		if !left.Enabled {
			continue
		}
		target, err := url.Parse(left.TargetURL)
		if err != nil || target.Hostname() == "" || (target.Scheme != "http" && target.Scheme != "https") || target.User != nil {
			add("reverse_proxy_invalid_target", "error", "Reverse proxy target must be an absolute HTTP(S) URL without credentials.", left.ID)
		}
		if strings.Contains(left.MatchHost, "*") {
			add("reverse_proxy_invalid_match_host", "error", "Reverse proxy routes require an exact host.", left.ID)
		}
		if unsafeRoutingPath(raw.MatchPathPrefix) {
			add("reverse_proxy_invalid_path_prefix", "error", "Reverse proxy path contains an unsafe parent segment.", left.ID)
		}
		if left.MatchScheme != "" && left.MatchScheme != "http" && left.MatchScheme != "https" {
			add("reverse_proxy_invalid_match_scheme", "error", "Reverse proxy match scheme must be HTTP or HTTPS.", left.ID)
		}
		if left.MatchHost == "" && left.MatchScheme == "" && left.MatchPathPrefix == "" {
			add("reverse_proxy_empty_match", "warning", "Reverse proxy rule matches every HTTP request.", left.ID)
		}
		// A same-host rewrite is diagnosed using the exact runtime matcher.
		if err == nil && target != nil && left.MatchHost != "" && matchesReverseProxyRoute(left, target) {
			add("reverse_proxy_loop", "error", "Reverse proxy target matches its own route.", left.ID)
		}
		if err == nil && target != nil && left.PreserveHost && left.MatchHost != "" && !strings.EqualFold(left.MatchHost, target.Hostname()) {
			add("reverse_proxy_preserve_host_conflict", "warning", "Reverse proxy preserves Host while changing the target host.", left.ID)
		}
		for _, rawRight := range rules[index+1:] {
			right := normalizeReverseProxyRule(rawRight)
			if right.Enabled && reverseProxyRoutesOverlap(left, right) {
				add("reverse_proxy_rule_overlap", "warning", "Reverse proxy rules overlap; the first matching rule wins.", left.ID, right.ID)
			}
		}
	}
	return issues
}

type RoutingInspectionInput struct {
	ReverseProxyRules      []ReverseProxyRule      `json:"reverseProxyRules"`
	ClientCertificateRules []ClientCertificateRule `json:"clientCertificateRules"`
	SSLBypassDomains       []string                `json:"sslBypassDomains"`
	DNSOverrides           map[string]string       `json:"dnsOverrides"`
	UpstreamProxyURL       string                  `json:"upstreamProxyUrl"`
}

func InspectNetworkRoutingRules(value string) string {
	var input RoutingInspectionInput
	if err := json.Unmarshal([]byte(value), &input); err != nil {
		payload, _ := json.Marshal(map[string]any{"issues": []RoutingInspectionIssue{{
			Code: "routing_invalid_json", Severity: "error", Message: fmt.Sprint(err), RuleIDs: []string{},
		}}})
		return string(payload)
	}
	issues := inspectReverseProxyRules(input.ReverseProxyRules)
	add := func(code, severity, message string, ids ...string) {
		issues = append(issues, RoutingInspectionIssue{code, severity, message, ids})
	}
	upstream, _ := url.Parse(input.UpstreamProxyURL)
	for _, raw := range input.ReverseProxyRules {
		rule := normalizeReverseProxyRule(raw)
		if !rule.Enabled {
			continue
		}
		if input.DNSOverrides[rule.MatchHost] != "" {
			add("reverse_proxy_dns_override_overlap", "warning", "DNS overrides apply when dialing the final destination after HTTP routing.", rule.ID)
		}
		target, _ := url.Parse(rule.TargetURL)
		if target != nil && upstream != nil && upstream.Hostname() != "" && strings.EqualFold(target.Hostname(), upstream.Hostname()) {
			add("reverse_proxy_upstream_overlap", "warning", "The route targets the upstream proxy host; review the intended connection topology.", rule.ID)
		}
	}
	for index, rule := range input.ClientCertificateRules {
		if !rule.Enabled {
			continue
		}
		pattern := normalizeClientCertificateHost(rule.MatchHost)
		if !validClientCertificatePattern(pattern) {
			add("client_certificate_invalid_match_host", "error", "Client certificate host must be exact or a single leading wildcard.", rule.ID)
		}
		for _, right := range input.ClientCertificateRules[index+1:] {
			other := normalizeClientCertificateHost(right.MatchHost)
			if right.Enabled && (pattern == other || matchesClientCertificateHost(pattern, other) || matchesClientCertificateHost(other, pattern)) {
				add("client_certificate_duplicate_host", "warning", "Client certificate rules overlap; the first matching rule wins.", rule.ID, right.ID)
			}
		}
		for _, domain := range input.SSLBypassDomains {
			witness := strings.Replace(pattern, "*.", "policy-check.", 1)
			normalizedDomain := normalizeBypassHost(domain)
			if matchesSSLBypassHost(witness, normalizedDomain) || matchesClientCertificateHost(pattern, normalizedDomain) {
				add("client_certificate_ssl_bypass_overlap", "error", "SSL bypass forwards the connection without the outbound mTLS interception path.", rule.ID)
				break
			}
		}
	}
	payload, _ := json.Marshal(map[string]any{"issues": issues, "matchSemantics": "path-segments-v1"})
	return string(payload)
}
