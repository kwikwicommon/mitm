package mitm

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"sync"
)

type gatewayDomainRule struct {
	Host     string `json:"host"`
	Action   string `json:"action"`
	Upstream string `json:"upstream,omitempty"`
}

var gatewayDomains = struct {
	sync.RWMutex
	rules []gatewayDomainRule
}{}

var gatewayHostname = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$`)

func setGatewayDomainRules(payload string) error {
	rules, err := compileGatewayDomainRules(payload)
	if err != nil {
		return err
	}
	gatewayDomains.Lock()
	gatewayDomains.rules = rules
	gatewayDomains.Unlock()
	return nil
}

func compileGatewayDomainRules(payload string) ([]gatewayDomainRule, error) {
	var rules []gatewayDomainRule
	if err := json.Unmarshal([]byte(payload), &rules); err != nil {
		return nil, err
	}
	if len(rules) > 128 {
		return nil, fmt.Errorf("at most 128 Gateway rules are allowed")
	}
	seen := make(map[string]bool)
	for index, rule := range rules {
		rule.Host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rule.Host)), ".")
		host := strings.TrimPrefix(rule.Host, "*.")
		if len(host) > 253 || (!gatewayHostname.MatchString(host) && net.ParseIP(host) == nil) || strings.Contains(host, "..") {
			return nil, fmt.Errorf("invalid Gateway domain at position %d", index+1)
		}
		if seen[rule.Host] {
			return nil, fmt.Errorf("duplicate Gateway domain at position %d", index+1)
		}
		seen[rule.Host] = true
		switch rule.Action {
		case "allow", "silent", "block", "pause":
			rule.Upstream = ""
		case "upstream":
			upstream, err := url.Parse(strings.TrimSpace(rule.Upstream))
			if err != nil || upstream.Hostname() == "" || upstream.RawQuery != "" || upstream.Fragment != "" || (upstream.Path != "" && upstream.Path != "/") {
				return nil, fmt.Errorf("invalid upstream address at position %d", index+1)
			}
			switch upstream.Scheme {
			case "http", "https", "socks5", "socks5h":
			default:
				return nil, fmt.Errorf("unsupported Gateway upstream protocol at position %d", index+1)
			}
			rule.Upstream = upstream.String()
		default:
			return nil, fmt.Errorf("unsupported Gateway action at position %d", index+1)
		}
		rules[index] = rule
	}
	return rules, nil
}

func gatewayRuleFor(host string) gatewayDomainRule {
	gatewayDomains.RLock()
	defer gatewayDomains.RUnlock()
	return selectGatewayDomainRule(host, gatewayDomains.rules)
}

func selectGatewayDomainRule(host string, rules []gatewayDomainRule) gatewayDomainRule {
	host = normalizeBypassHost(host)
	var best gatewayDomainRule
	for _, rule := range rules {
		if rule.Host == host {
			return rule
		}
		if strings.HasPrefix(rule.Host, "*.") && strings.HasSuffix(host, rule.Host[1:]) && len(rule.Host) > len(best.Host) {
			best = rule
		}
	}
	return best
}

func gatewayBypassesSSL(host string) bool {
	return gatewayBypassesSSLWithPolicy(nil, host)
}

func gatewayBypassesSSLWithPolicy(ctx context.Context, host string) bool {
	rule := gatewayRuleWithPolicy(ctx, host)
	if rule.Action != "" {
		return rule.Action == "silent"
	}
	if network := activeNetworkPolicy(ctx); network != nil {
		return sslBypassMatches(host, network.sslBypass)
	}
	return shouldBypassSSL(host)
}

func gatewayUpstreamURL(host string) string {
	if rule := gatewayRuleFor(host); rule.Action == "upstream" {
		return rule.Upstream
	}
	upstreamProxyMutex.RLock()
	defer upstreamProxyMutex.RUnlock()
	return strings.TrimSpace(upstreamProxyURL)
}
