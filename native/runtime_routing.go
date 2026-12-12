package mitm

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

var (
	reverseProxyRules   []ReverseProxyRule
	reverseProxyRulesMu sync.RWMutex
	portForwardRules    []PortForwardRule
	portForwardManager  = newPortForwardListenerManager()
)

type ReverseProxyRule struct {
	ID              string `json:"id,omitempty"`
	Enabled         bool   `json:"enabled"`
	MatchHost       string `json:"matchHost,omitempty"`
	MatchPathPrefix string `json:"matchPathPrefix,omitempty"`
	MatchScheme     string `json:"matchScheme,omitempty"`
	TargetURL       string `json:"targetUrl"`
	PreserveHost    bool   `json:"preserveHost,omitempty"`
	LocalEntry      bool   `json:"localEntry,omitempty"`
}

type PortForwardRule struct {
	ID         string `json:"id,omitempty"`
	Enabled    bool   `json:"enabled"`
	ListenHost string `json:"listenHost,omitempty"`
	LocalPort  int    `json:"localPort"`
	RemoteHost string `json:"remoteHost"`
	RemotePort int    `json:"remotePort"`
}

func SetReverseProxyRules(rulesJSON string) error {
	rules, err := compileReverseProxyRules(rulesJSON)
	if err != nil {
		return err
	}
	reverseProxyRulesMu.Lock()
	reverseProxyRules = rules
	reverseProxyRulesMu.Unlock()
	return nil
}

func compileReverseProxyRules(rulesJSON string) ([]ReverseProxyRule, error) {
	var rules []ReverseProxyRule
	if strings.TrimSpace(rulesJSON) != "" {
		if err := json.Unmarshal([]byte(rulesJSON), &rules); err != nil {
			return nil, err
		}
	}

	for index := range rules {
		rules[index] = normalizeReverseProxyRule(rules[index])
	}
	for _, issue := range inspectReverseProxyRules(rules) {
		if issue.Severity == "error" {
			return nil, fmt.Errorf("%s: %s", issue.Code, issue.Message)
		}
	}
	return rules, nil
}

func SetPortForwardRules(rulesJSON string) error {
	if deviceCaptureRuntime() {
		return fmt.Errorf("port forwarding listeners are unavailable in device capture")
	}
	var rules []PortForwardRule
	if strings.TrimSpace(rulesJSON) != "" {
		if err := json.Unmarshal([]byte(rulesJSON), &rules); err != nil {
			return err
		}
	}

	if err := portForwardManager.reload(rules); err != nil {
		return err
	}
	portForwardManager.mu.Lock()
	portForwardRules = append([]PortForwardRule(nil), rules...)
	portForwardManager.mu.Unlock()
	return nil
}

// acceptLocalReverseProxyRequest admits origin-form requests only when they
// match an explicitly configured loopback entry.
func acceptLocalReverseProxyRequest(req *http.Request) bool {
	peer, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil || !net.ParseIP(peer).IsLoopback() {
		return false
	}
	candidate := *req.URL
	candidate.Scheme = "http"
	candidate.Host = req.Host
	if candidate.Hostname() != "127.0.0.1" {
		return false
	}

	for _, rule := range reverseRulesForContext(req.Context()) {
		if rule.Enabled && rule.LocalEntry && matchesReverseProxyRoute(rule, &candidate) {
			req.URL = &candidate
			return true
		}
	}
	return false
}

func reverseRulesForContext(ctx context.Context) []ReverseProxyRule {
	if network := activeNetworkPolicy(ctx); network != nil {
		return network.reverse
	}
	reverseProxyRulesMu.RLock()
	defer reverseProxyRulesMu.RUnlock()
	return append([]ReverseProxyRule(nil), reverseProxyRules...)
}

func applyReverseProxyRule(req *http.Request) *http.Request {
	return routeReverseProxyRequest(req, false)
}

// Local entries are listener routes and remain active when policy execution is silent.
func applyLocalReverseProxyEntry(req *http.Request) *http.Request {
	return routeReverseProxyRequest(req, true)
}

func routeReverseProxyRequest(req *http.Request, localEntryOnly bool) *http.Request {
	if req == nil || req.URL == nil {
		return req
	}
	for _, rule := range reverseRulesForContext(req.Context()) {
		if !rule.Enabled || (localEntryOnly && !rule.LocalEntry) || !matchesReverseProxyRoute(rule, req.URL) {
			continue
		}

		targetURL, err := url.Parse(rule.TargetURL)
		if err != nil || targetURL.Host == "" {
			continue
		}

		rewritten := req.Clone(req.Context())
		rewritten.URL = cloneURL(req.URL)
		if targetURL.Scheme != "" {
			rewritten.URL.Scheme = targetURL.Scheme
		}
		rewritten.URL.Host = targetURL.Host
		suffix := req.URL.Path
		if rule.LocalEntry {
			suffix = strings.TrimPrefix(suffix, strings.TrimSuffix(rule.MatchPathPrefix, "/"))
		}
		rewritten.URL.Path = joinURLPath(targetURL.Path, suffix)
		rewritten.URL.RawPath = ""
		if targetURL.RawQuery != "" {
			if rewritten.URL.RawQuery != "" {
				rewritten.URL.RawQuery = targetURL.RawQuery + "&" + rewritten.URL.RawQuery
			} else {
				rewritten.URL.RawQuery = targetURL.RawQuery
			}
		}
		if !rule.PreserveHost {
			rewritten.Host = targetURL.Host
		}
		debugProxy("[PROXY] applied reverse proxy rule %s", rule.ID)
		return rewritten
	}

	return req
}

func cloneURL(source *url.URL) *url.URL {
	if source == nil {
		return &url.URL{}
	}
	cloned := *source
	return &cloned
}

func joinURLPath(basePath string, suffixPath string) string {
	switch {
	case basePath == "":
		if suffixPath == "" {
			return "/"
		}
		return suffixPath
	case suffixPath == "":
		return basePath
	case strings.HasSuffix(basePath, "/") && strings.HasPrefix(suffixPath, "/"):
		return basePath + strings.TrimPrefix(suffixPath, "/")
	case !strings.HasSuffix(basePath, "/") && !strings.HasPrefix(suffixPath, "/"):
		return basePath + "/" + suffixPath
	default:
		return basePath + suffixPath
	}
}

func targetAddressFromRequest(req *http.Request) string {
	if req == nil || req.URL == nil || req.URL.Host == "" {
		return ""
	}
	port := req.URL.Port()
	if port == "" {
		switch strings.ToLower(req.URL.Scheme) {
		case "https", "wss":
			port = "443"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(req.URL.Hostname(), port)
}

type portForwardListenerManager struct {
	mu        sync.Mutex
	listeners map[string]net.Listener
	rules     map[string]PortForwardRule
}

func newPortForwardListenerManager() *portForwardListenerManager {
	return &portForwardListenerManager{
		listeners: make(map[string]net.Listener),
		rules:     make(map[string]PortForwardRule),
	}
}

func (m *portForwardListenerManager) reload(rules []PortForwardRule) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	desired := make(map[string]PortForwardRule)
	for _, rule := range rules {
		rule.ListenHost = strings.TrimSpace(rule.ListenHost)
		rule.RemoteHost = strings.TrimSpace(rule.RemoteHost)
		if !rule.Enabled ||
			!isValidTCPPort(rule.LocalPort) ||
			rule.RemoteHost == "" ||
			!isValidTCPPort(rule.RemotePort) {
			continue
		}
		listenHost := rule.ListenHost
		if listenHost == "" {
			listenHost = "127.0.0.1"
		}
		key := net.JoinHostPort(listenHost, fmt.Sprintf("%d", rule.LocalPort))
		desired[key] = rule
	}

	newListeners := make(map[string]net.Listener)
	for key := range desired {
		if _, exists := m.listeners[key]; exists {
			continue
		}
		listener, err := net.Listen("tcp", key)
		if err != nil {
			for _, opened := range newListeners {
				_ = opened.Close()
			}
			return err
		}
		newListeners[key] = listener
	}

	for key, listener := range m.listeners {
		if _, keep := desired[key]; keep {
			continue
		}
		_ = listener.Close()
		delete(m.listeners, key)
		delete(m.rules, key)
	}

	for key, rule := range desired {
		m.rules[key] = rule
	}
	for key, listener := range newListeners {
		m.listeners[key] = listener
		safeGo("port-forward-listener", func() { m.serveForwardListener(key, listener) }, func() { _ = listener.Close() })
	}

	return nil
}

func (m *portForwardListenerManager) stopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()

	for key, listener := range m.listeners {
		_ = listener.Close()
		delete(m.listeners, key)
		delete(m.rules, key)
	}
}

func (m *portForwardListenerManager) serveForwardListener(key string, listener net.Listener) {
	for {
		clientConn, err := listener.Accept()
		if err != nil {
			return
		}

		safeGo("port-forward-client", func() {
			conn := clientConn
			policyPublishMu.Lock()
			remoteAddress := m.remoteAddressForRule(key)
			engine := engineForContext(nil)
			policyPublishMu.Unlock()
			if remoteAddress == "" {
				_ = conn.Close()
				return
			}
			resolved := engine.ResolveDialAddress(remoteAddress, nil)
			dialCtx, cancel := contextWithDefaultTimeout(context.Background(), runtimeGatewayDialTimeout)
			targetConn, dialErr := gatewayDialer().DialContext(dialCtx, "tcp", resolved.ResolvedAddress)
			cancel()
			if dialErr != nil {
				_ = conn.Close()
				return
			}
			transferBidirectional(conn, targetConn)
		}, func() { _ = clientConn.Close() })
	}
}

func (m *portForwardListenerManager) remoteAddressForRule(key string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	rule, ok := m.rules[key]
	if !ok {
		return ""
	}
	return net.JoinHostPort(rule.RemoteHost, fmt.Sprintf("%d", rule.RemotePort))
}

func isValidTCPPort(port int) bool {
	return port > 0 && port <= 65535
}
