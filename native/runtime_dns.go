package mitm

import (
	"net"
	"strings"
)

func SetDNSOverrides(overridesJSON string) error {
	return trafficPolicyEngine.SetDNSOverrides(overridesJSON)
}

func resolveDialAddress(address string) (string, string) {
	resolved := trafficPolicyEngine.ResolveDialAddress(address, nil)
	return resolved.ResolvedAddress, resolved.ServerName
}

func lookupDNSOverride(host string) string {
	return trafficPolicyEngine.LookupDNSOverride(host)
}

func normalizeDNSOverrideHost(host string) string {
	normalized := strings.TrimSpace(strings.ToLower(host))
	if normalized == "" {
		return ""
	}

	if parsedIP := net.ParseIP(normalized); parsedIP != nil {
		return parsedIP.String()
	}

	if splitHost, _, err := net.SplitHostPort(normalized); err == nil {
		normalized = splitHost
	}

	normalized = strings.TrimPrefix(normalized, "[")
	normalized = strings.TrimSuffix(normalized, "]")
	if parsedIP := net.ParseIP(normalized); parsedIP != nil {
		return parsedIP.String()
	}
	return strings.TrimSuffix(normalized, ".")
}
