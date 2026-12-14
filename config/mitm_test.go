package config

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/http"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/mitm"
	"github.com/metacubex/mihomo/rewrite"
	"golang.org/x/exp/slices"
)

func TestParseMitmDomainExclusions(t *testing.T) {
	raw, err := UnmarshalRawConfig([]byte(`
mitm:
  enable: true
  ports: [443]
  domain: [+.example.org]
  exclude-domain: [private.example.org]
  auto-quic-fallback: true
`))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := parseMitm(raw.Mitm, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AutoQUICFallback || !cfg.ShouldHandleDomain("example.org") || cfg.ShouldHandleDomain("private.EXAMPLE.ORG.") || cfg.ShouldHandleDomain("other.test") {
		t.Fatal("excluded domains should override the domain filter")
	}
	raw.Mitm.Domain = nil
	cfg, err = parseMitm(raw.Mitm, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.HasDomainFilter() || cfg.ShouldHandleDomain("") || cfg.ShouldHandleDomain("private.example.org") || !cfg.ShouldHandleDomain("other.test") {
		t.Fatal("an exclusion-only filter must still check the host")
	}
}

func TestParseMitmRequiresActionOnActiveRule(t *testing.T) {
	const profile = "mitm:\n  enable: true\n  rules:\n    - {url: other, enabled: false}\n    - {url: 'a.example'%s}\n"
	for _, field := range []string{"", ", action: null"} {
		raw, err := UnmarshalRawConfig([]byte(strings.Replace(profile, "%s", field, 1)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseMitm(raw.Mitm, nil); err == nil || !strings.Contains(err.Error(), "mitm.rules[1].action") {
			t.Fatalf("active rule with %q: expected indexed action error, got %v", field, err)
		}
	}
	raw, err := UnmarshalRawConfig([]byte(strings.Replace(profile, "%s", ", action: reject", 1)))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := parseMitm(raw.Mitm, nil)
	if err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	go mitm.HandleConn(server, &C.Metadata{}, nil, &mitm.Option{Handler: rewrite.NewHandler(cfg.Rules)})
	if _, err := io.WriteString(client, "GET / HTTP/1.1\r\nHost: a.example\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("explicit reject = %s, want HTTP 404", resp.Status)
	}
}

func TestParseMitmRuleErrorField(t *testing.T) {
	bad := "["
	for _, tc := range []struct {
		field string
		rule  rewrite.RawMitmRule
	}{
		{"url", rewrite.RawMitmRule{Action: C.MitmReject, Url: bad}},
		{"old", rewrite.RawMitmRule{Action: C.MitmRequestHeader, Old: &bad}},
		{"old", rewrite.RawMitmRule{Action: C.MitmResponseBody, Old: &bad}},
	} {
		t.Run(tc.rule.Action.String(), func(t *testing.T) {
			raw := RawMitm{Rules: []rewrite.RawMitmRule{{Action: C.MitmResponseHeader}, tc.rule}}
			cfg, err := parseMitm(raw, nil)
			if cfg != nil || err == nil || !strings.Contains(err.Error(), "mitm.rules[1]."+tc.field) || !strings.Contains(err.Error(), "unterminated") {
				t.Fatalf("expected indexed %s field and regex syntax error, got config=%v error=%v", tc.field, cfg, err)
			}
		})
	}
}

func TestParseMitmKeepsRuleOrderWithinEachPhase(t *testing.T) {
	raw, err := UnmarshalRawConfig([]byte(`
mitm:
  rules:
    - {url: ' A ', action: request-header}
    - {url: '[', action: reject, enabled: false}
    - {url: B, action: response-body}
    - {url: C, action: reject, old: '[', enabled: true, author: Example, description: Sample}
    - {url: E, action: response-header, enabled: false}
    - {url: D, action: response-header}
    - {url: G, action: request-js-binary, script: 'function rewrite(m) { return m }'}
    - {url: F, action: response-js-binary, script: 'function rewrite(m) { return m }'}
    - {url: '', action: '307', new: ''}
`))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := parseMitm(raw.Mitm, nil)
	if err != nil {
		t.Fatal(err)
	}
	var request, response []string
	cfg.Rules.SearchInRequest(func(rule C.Rewrite) bool {
		request = append(request, rule.URLRegx().String())
		return false
	})
	cfg.Rules.SearchInResponse(func(rule C.Rewrite) bool {
		response = append(response, rule.URLRegx().String())
		return false
	})
	if !slices.Equal(request, []string{"A", "C", "G", ""}) || !slices.Equal(response, []string{"B", "D", "F"}) {
		t.Fatalf("compiled request order %q, response order %q", request, response)
	}
}

func TestParseMitmConfig(t *testing.T) {
	raw, err := UnmarshalRawConfig([]byte(`
mitm:
  enable: true
  domain:
    - +.example.com
    - +.domain.com
  ports: [80, 443, 8443]
  encrypted-sni-policy: reject
  rules:
    - url: '^https?://ads\.example\.com/.*'
      action: reject
    - url: '^https?://api\.example\.com/v1/(.*)'
      action: '302'
      new: 'https://api.example.com/v2/$1'
    - url: '^https?://example\.com/.*'
      action: request-header
      old: 'User-Agent: .*'
      new: 'User-Agent: mihomo-mitm'
    - url: '^https?://example\.com/score'
      action: response-body
      old: '"score":\d+'
      new: '"score":999'
`))
	if err != nil {
		t.Fatal(err)
	}

	mitm, err := parseMitm(raw.Mitm, nil)
	if err != nil {
		t.Fatal(err)
	}
	if mitm == nil || !mitm.Enable {
		t.Fatal("expected MITM to be enabled")
	}
	if !mitm.ShouldHandleDomain("example.com") || !mitm.ShouldHandleDomain("ads.example.com") || !mitm.ShouldHandleDomain("api.domain.com") {
		t.Fatalf("expected MITM domain filter to match configured domains and subdomains: %#v", mitm.Domain)
	}
	if mitm.ShouldHandleDomain("example.org") {
		t.Fatal("expected MITM domain filter not to match unconfigured domain")
	}
	if mitm.EncryptedSNIPolicy != C.MitmEncryptedSNIReject {
		t.Fatalf("expected encrypted-sni-policy reject, got %s", mitm.EncryptedSNIPolicy.String())
	}
	if !mitm.ShouldHandle(80) || !mitm.ShouldHandle(443) || !mitm.ShouldHandle(8443) {
		t.Fatalf("expected MITM ports to include 80, 443, and 8443: %#v", mitm.Ports)
	}
	if mitm.ShouldHandle(8080) {
		t.Fatal("expected MITM not to handle unconfigured port 8080")
	}

	var found302 bool
	mitm.Rules.SearchInRequest(func(rule C.Rewrite) bool {
		if rule.RuleType() == C.Mitm302 {
			found302 = true
			return true
		}
		return false
	})
	if !found302 {
		t.Fatal("expected 302 rewrite rule to be parsed as a request rule")
	}

	var foundResponseBody bool
	mitm.Rules.SearchInResponse(func(rule C.Rewrite) bool {
		if rule.RuleType() == C.MitmResponseBody {
			foundResponseBody = true
			return true
		}
		return false
	})
	if !foundResponseBody {
		t.Fatal("expected response-body rewrite rule to be parsed as a response rule")
	}
}

func TestParseMitmConfigDefaultEncryptedSNIPolicy(t *testing.T) {
	raw, err := UnmarshalRawConfig([]byte(`
mitm:
  enable: true
  domain:
    - example.com
  ports: [443]
`))
	if err != nil {
		t.Fatal(err)
	}

	mitm, err := parseMitm(raw.Mitm, nil)
	if err != nil {
		t.Fatal(err)
	}
	if mitm.EncryptedSNIPolicy != C.MitmEncryptedSNISkip {
		t.Fatalf("expected default encrypted-sni-policy skip, got %s", mitm.EncryptedSNIPolicy.String())
	}
}

func TestParseMitmDomainMatchesDomainSyntax(t *testing.T) {
	raw, err := UnmarshalRawConfig([]byte(`
mitm:
  enable: true
  domain:
    - example.com
    - +.domain.com
  ports: [443]
`))
	if err != nil {
		t.Fatal(err)
	}

	mitm, err := parseMitm(raw.Mitm, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !mitm.ShouldHandleDomain("example.com") {
		t.Fatal("expected bare domain to match itself")
	}
	if mitm.ShouldHandleDomain("www.example.com") {
		t.Fatal("expected bare domain not to match subdomains")
	}
	if !mitm.ShouldHandleDomain("domain.com") || !mitm.ShouldHandleDomain("www.domain.com") {
		t.Fatal("expected +.domain.com to match itself and subdomains")
	}
}

func TestParseMitmConfigMatchesBeeceptorExample(t *testing.T) {
	raw, err := UnmarshalRawConfig([]byte(`
mitm:
  enable: true
  domain:
    - +.beeceptor.com
  ports: [80, 443, 8443]
  rules:
    - url: '^https?://echo\.free\.beeceptor\.com/.*'
      action: request-header
      old: 'User-Agent: .*'
      new: 'User-Agent: mihomo-mitm'
`))
	if err != nil {
		t.Fatal(err)
	}

	mitm, err := parseMitm(raw.Mitm, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !mitm.ShouldHandleDomain("echo.free.beeceptor.com") {
		t.Fatal("expected +.beeceptor.com to match echo.free.beeceptor.com")
	}
	if !mitm.ShouldHandle(443) {
		t.Fatal("expected MITM to handle port 443")
	}

	var foundRequestHeader bool
	mitm.Rules.SearchInRequest(func(rule C.Rewrite) bool {
		matched, err := rule.URLRegx().MatchString("https://echo.free.beeceptor.com/")
		if err != nil {
			t.Fatal(err)
		}
		foundRequestHeader = rule.RuleType() == C.MitmRequestHeader && matched
		return foundRequestHeader
	})
	if !foundRequestHeader {
		t.Fatal("expected Beeceptor request-header rule to match https://echo.free.beeceptor.com/")
	}
}
