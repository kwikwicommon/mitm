package mitm

import (
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func normalizeHTTP3DowngradeDomains(domains []string) ([]string, error) {
	if len(domains) > 128 {
		return nil, fmt.Errorf("at most 128 HTTP/3 downgrade domains are supported")
	}
	seen := make(map[string]bool)
	result := make([]string, 0, len(domains))
	for _, domain := range domains {
		domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
		host := strings.TrimPrefix(domain, "*.")
		if host == "" || len(host) > 253 || net.ParseIP(host) != nil {
			return nil, fmt.Errorf("invalid HTTP/3 downgrade domain %q", domain)
		}
		for _, label := range strings.Split(host, ".") {
			if len(label) > 63 || !gatewayHostname.MatchString(label) || strings.Contains(label, ".") {
				return nil, fmt.Errorf("invalid HTTP/3 downgrade domain %q", domain)
			}
		}
		if !seen[domain] {
			seen[domain] = true
			result = append(result, domain)
		}
	}
	sort.Strings(result)
	return result, nil
}

func http3RequiresTCP(host string) bool {
	host = normalizeBypassHost(host)
	if host == "" {
		return false
	}
	captureModes.mu.Lock()
	defer captureModes.mu.Unlock()
	for _, domain := range captureModes.http3DowngradeDomains {
		if host == domain || strings.HasPrefix(domain, "*.") && strings.HasSuffix(host, domain[1:]) {
			return true
		}
	}
	return false
}

func filterHTTP3Advertisement(host string, headers http.Header) {
	if http3RequiresTCP(host) {
		headers.Del("Alt-Svc")
	}
}

func closeDowngradedHTTP3Connections() {
	var connections []*quic.Conn
	http3State.mu.Lock()
	for connection, host := range http3State.connections {
		if http3RequiresTCP(host) {
			connections = append(connections, connection)
		}
	}
	http3State.mu.Unlock()
	for _, connection := range connections {
		_ = connection.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeRequestRejected), "This domain requires HTTP over TCP.")
	}
}
