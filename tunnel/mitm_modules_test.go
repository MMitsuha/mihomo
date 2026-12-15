package tunnel

import (
	"testing"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/rewrite"
)

func TestMitmModuleScopeAndPriority(t *testing.T) {
	makeModule := func(host string, port uint16, action C.RewriteType) *C.MitmConfig {
		rules, err := rewrite.ParseRewriteRules([]rewrite.RawMitmRule{{Url: ".*", Action: action}})
		if err != nil {
			t.Fatal(err)
		}
		return &C.MitmConfig{Enable: true, DomainMatchers: testMitmDomainMatchers(t, host), Ports: []uint16{port}, Rules: rules}
	}
	layers := []*C.MitmConfig{
		makeModule("a.test", 80, C.MitmReject),
		makeModule("b.test", 443, C.MitmRejectDict),
		makeModule("a.test", 80, C.MitmRejectArray),
	}
	for _, test := range []struct {
		host  string
		port  uint16
		count int
		first C.RewriteType
	}{
		{"a.test", 443, 0, 0},
		{"b.test", 80, 0, 0},
		{"a.test", 80, 2, C.MitmReject},
		{"b.test", 443, 1, C.MitmRejectDict},
		{"other.test", 443, 0, 0},
	} {
		meta := &C.Metadata{DstPort: test.port}
		picked, decision := selectMitmLayers(layers, meta, mitmPrefilterResult{host: test.host})
		if test.count == 0 {
			if decision != mitmDecisionSkip || picked != nil {
				t.Fatalf("unexpected interception: %s:%d", test.host, test.port)
			}
			continue
		}
		if picked == nil || decision != mitmDecisionHandle || meta.SniffHost != test.host {
			t.Fatalf("not handled: %s:%d", test.host, test.port)
		}
		var actions []C.RewriteType
		picked.Rules.SearchInRequest(func(rule C.Rewrite) bool {
			actions = append(actions, rule.RuleType())
			return false
		})
		if len(actions) != test.count || actions[0] != test.first {
			t.Fatalf("matching actions: %v", actions)
		}
	}
}

func TestMitmAllPortsRequiresProtocolAndRespectsBypass(t *testing.T) {
	layer := &C.MitmConfig{Enable: true, AllPorts: true, AutoQUICFallback: true, DomainMatchers: testMitmDomainMatchers(t, "example.org")}
	group := &C.MitmConfig{Enable: true, AllPorts: true, Layers: []*C.MitmConfig{layer}, ExcludeDomainMatchers: testMitmDomainMatchers(t, "private.example.org")}
	if !shouldFallbackQUIC(group, "www.example.org") || shouldFallbackQUIC(group, "private.example.org") || shouldFallbackQUIC(group, "other.test") {
		t.Fatal("QUIC did not respect module exclusions")
	}
	meta := &C.Metadata{Host: "www.example.org", DstPort: 2222, NetWork: C.TCP}
	if _, decision := selectMitmLayers(group.Layers, meta, mitmPrefilterResult{}); decision != mitmDecisionSkip {
		t.Fatal("raw stream matched wildcard scope")
	}
	if _, decision := selectMitmLayers(group.Layers, meta, mitmPrefilterResult{host: meta.Host}); decision != mitmDecisionHandle {
		t.Fatal("TLS did not match wildcard scope")
	}
	defer restoreMitmConfigForTest(setMitmConfigForTest(group))(t)
	unrelated := &C.Metadata{Host: "other.test", DstPort: 2222, NetWork: C.TCP}
	if _, decision := getMitmConfig(nil, unrelated); decision != mitmDecisionSkip {
		t.Fatal("unrelated server-first protocol intercepted")
	}
}
