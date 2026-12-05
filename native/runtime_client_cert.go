package mitm

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
)

var (
	clientCertificateRules   []ClientCertificateRule
	clientCertificateRulesMu sync.RWMutex
)

type ClientCertificateRule struct {
	ID              string `json:"id,omitempty"`
	Enabled         bool   `json:"enabled"`
	MatchHost       string `json:"matchHost"`
	CertificatePath string `json:"certificatePath"`
	KeyPath         string `json:"keyPath"`
	certificate     *tls.Certificate
}

func SetClientCertificateRules(rulesJSON string) error {
	rules, err := compileClientCertificateRules(rulesJSON)
	if err != nil {
		return err
	}
	clientCertificateRulesMu.Lock()
	clientCertificateRules = rules
	clientCertificateRulesMu.Unlock()
	return nil
}

func compileClientCertificateRules(rulesJSON string) ([]ClientCertificateRule, error) {
	var rules []ClientCertificateRule
	if strings.TrimSpace(rulesJSON) != "" {
		if err := json.Unmarshal([]byte(rulesJSON), &rules); err != nil {
			return nil, err
		}
	}

	resolvedRules := make([]ClientCertificateRule, 0, len(rules))
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		if !validClientCertificatePattern(rule.MatchHost) {
			return nil, fmt.Errorf("client_certificate_invalid_match_host: %q", rule.MatchHost)
		}
		if strings.TrimSpace(rule.MatchHost) == "" ||
			strings.TrimSpace(rule.CertificatePath) == "" ||
			strings.TrimSpace(rule.KeyPath) == "" {
			continue
		}
		certificatePath := strings.TrimSpace(rule.CertificatePath)
		keyPath := strings.TrimSpace(rule.KeyPath)
		certificate, err := tls.LoadX509KeyPair(certificatePath, keyPath)
		if err != nil {
			return nil, err
		}
		rule.MatchHost = normalizeClientCertificateHost(rule.MatchHost)
		rule.CertificatePath = certificatePath
		rule.KeyPath = keyPath
		rule.certificate = &certificate
		resolvedRules = append(resolvedRules, rule)
	}

	return resolvedRules, nil
}

func resolveClientCertificate(serverName string) (*tls.Certificate, error) {
	clientCertificateRulesMu.RLock()
	rules := append([]ClientCertificateRule(nil), clientCertificateRules...)
	clientCertificateRulesMu.RUnlock()
	return selectClientCertificate(serverName, rules)
}

func selectClientCertificate(serverName string, rules []ClientCertificateRule) (*tls.Certificate, error) {
	normalizedServerName := normalizeClientCertificateHost(serverName)
	if normalizedServerName == "" {
		return nil, nil
	}

	for _, rule := range rules {
		if !matchesClientCertificateHost(rule.MatchHost, normalizedServerName) {
			continue
		}
		if rule.certificate == nil {
			certificate, err := tls.LoadX509KeyPair(rule.CertificatePath, rule.KeyPath)
			if err != nil {
				return nil, err
			}
			return &certificate, nil
		}
		certificate := *rule.certificate
		return &certificate, nil
	}

	return nil, nil
}

func matchesClientCertificateHost(pattern string, host string) bool {
	normalizedPattern := normalizeClientCertificateHost(pattern)
	if normalizedPattern == "" {
		return false
	}
	if normalizedPattern == host {
		return true
	}
	if strings.HasPrefix(normalizedPattern, "*.") {
		suffix := strings.TrimPrefix(normalizedPattern, "*")
		return strings.HasSuffix(host, suffix) && strings.Count(host, ".") == strings.Count(strings.TrimPrefix(suffix, "."), ".")+1
	}
	return false
}

func normalizeClientCertificateHost(value string) string {
	return normalizeDNSOverrideHost(value)
}

func nonNilCertificates(certificate *tls.Certificate) []tls.Certificate {
	if certificate == nil {
		return nil
	}
	return []tls.Certificate{*certificate}
}

func validClientCertificatePattern(value string) bool {
	pattern := normalizeClientCertificateHost(value)
	return pattern != "" && (!strings.Contains(pattern, "*") ||
		(strings.HasPrefix(pattern, "*.") && len(pattern) > 2 && !strings.Contains(pattern[2:], "*")))
}
