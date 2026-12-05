package mitm

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestRoutingInspectionAndExecutionUsePathSegments(t *testing.T) {
	reverseProxyRulesMu.RLock()
	previous := append([]ReverseProxyRule(nil), reverseProxyRules...)
	reverseProxyRulesMu.RUnlock()
	t.Cleanup(func() { reverseProxyRulesMu.Lock(); reverseProxyRules = previous; reverseProxyRulesMu.Unlock() })
	if err := SetReverseProxyRules(`[{"id":"api","enabled":true,"matchHost":"source.test","matchPathPrefix":"/api/","targetUrl":"https://target.test"}]`); err != nil {
		t.Fatal(err)
	}
	for _, sample := range []struct {
		path    string
		matched bool
	}{
		{"/api", true}, {"/api/items", true}, {"/apix", false}, {"/api2", false},
	} {
		t.Run(sample.path, func(t *testing.T) {
			request, err := http.NewRequest("GET", "https://source.test"+sample.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			result := applyReverseProxyRule(request)
			if got := result.URL.Hostname() == "target.test"; got != sample.matched {
				t.Fatalf("matched=%v, want %v", got, sample.matched)
			}
		})
	}
	result := InspectNetworkRoutingRules(`{"reverseProxyRules":[
        {"id":"api","enabled":true,"matchHost":"source.test","matchPathPrefix":"/api","targetUrl":"https://target.test"},
        {"id":"apix","enabled":true,"matchHost":"source.test","matchPathPrefix":"/apix","targetUrl":"https://target.test"}
    ]}`)
	if strings.Contains(result, "reverse_proxy_rule_overlap") {
		t.Fatal(result)
	}
	input := `{"reverseProxyRules":[{"id":"a","enabled":true,"matchPathPrefix":"/api","targetUrl":"https://target.test"},{"id":"b","enabled":true,"matchPathPrefix":"/api/items","targetUrl":"https://target.test"}]}`
	if !strings.Contains(InspectNetworkRoutingRules(input), "reverse_proxy_rule_overlap") {
		t.Fatal("nested paths must overlap")
	}
}

func TestRoutingInspectionIsReadOnlyAndApplyRejectsInvalidTargets(t *testing.T) {
	reverseProxyRulesMu.RLock()
	previous := append([]ReverseProxyRule(nil), reverseProxyRules...)
	reverseProxyRulesMu.RUnlock()
	t.Cleanup(func() { reverseProxyRulesMu.Lock(); reverseProxyRules = previous; reverseProxyRulesMu.Unlock() })
	if err := SetReverseProxyRules(`[{"id":"valid","enabled":true,"matchHost":"source.test","targetUrl":"https://target.test"}]`); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"file:///tmp/file", "https://user:secret@target.test", "::::"} {
		rule, _ := json.Marshal([]ReverseProxyRule{{ID: "bad", Enabled: true, MatchHost: "source.test", TargetURL: target}})
		if err := SetReverseProxyRules(string(rule)); err == nil {
			t.Fatalf("accepted %q", target)
		}
	}
	if !strings.Contains(InspectNetworkRoutingRules(`{"reverseProxyRules":[{"id":"bad","enabled":true,"targetUrl":"file:///tmp/no"}]}`), "reverse_proxy_invalid_target") {
		t.Fatal("missing invalid target diagnostic")
	}
	reverseProxyRulesMu.RLock()
	defer reverseProxyRulesMu.RUnlock()
	if len(reverseProxyRules) != 1 || reverseProxyRules[0].ID != "valid" {
		t.Fatal("inspection or failed apply modified active rules")
	}
}

func TestRoutingInspectionUsesRuntimeCertificateWildcardSemantics(t *testing.T) {
	for _, sample := range []struct {
		host    string
		overlap bool
	}{
		{"api.example.com", true}, {"api.dev.example.com", false}, {"example.com", false},
	} {
		input, _ := json.Marshal(RoutingInspectionInput{ClientCertificateRules: []ClientCertificateRule{
			{ID: "wildcard", Enabled: true, MatchHost: "*.example.com"},
			{ID: "exact", Enabled: true, MatchHost: sample.host},
		}})
		output := InspectNetworkRoutingRules(string(input))
		if got := strings.Contains(output, "client_certificate_duplicate_host"); got != sample.overlap {
			t.Fatalf("host=%s got=%v output=%s", sample.host, got, output)
		}
	}
	output := InspectNetworkRoutingRules(`{"clientCertificateRules":[{"id":"client","enabled":true,"matchHost":"api.example.com"}],"sslBypassDomains":["example.com"]}`)
	if !strings.Contains(output, "client_certificate_ssl_bypass_overlap") {
		t.Fatal(output)
	}
	if !strings.Contains(InspectNetworkRoutingRules("invalid"), "routing_invalid_json") {
		t.Fatal("missing parse diagnostic")
	}
}
