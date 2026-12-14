package rewrite

import (
	"github.com/metacubex/http"
	C "github.com/metacubex/mihomo/constant"
	"testing"
)

func TestModuleConditionalRequests(t *testing.T) {
	raw := RawMitmRule{Action: C.MitmResponseHeader, WhenAny: [][]RawMatch{
		{{Field: "request-head", Pattern: `(?m)^User-Agent: Demo`}, {Field: "response.status", Pattern: `^200$`}},
		{{Field: "request.method", Pattern: "^HEAD$"}, {Field: "request.header", Header: "X-Skip", Missing: true}},
	}}
	conditions, err := parseConditions(raw)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", "https://example.test/a", nil)
	req.Header.Set("User-Agent", "Demo")
	res := &http.Response{StatusCode: 200}
	if !conditions.matches(req, res) {
		t.Fatal("positive request did not match")
	}
	res.StatusCode = 404
	if conditions.matches(req, res) {
		t.Fatal("response status condition ignored")
	}
	req.Method = "HEAD"
	if !conditions.matches(req, res) {
		t.Fatal("alternative did not match")
	}
	req.Header.Set("X-Skip", "1")
	if conditions.matches(req, res) {
		t.Fatal("missing header test ignored")
	}
	raw.Action = C.MitmReject
	if _, err := parseConditions(raw); err == nil {
		t.Fatal("request accepted response conditions")
	}
}

func TestModuleURLCaptureIsolation(t *testing.T) {
	rule := RawMitmRule{Url: `^https://example[.]test/([0-9]+)$`, Action: C.MitmRequestHeader, Operation: "set", Header: "X-Id", Continue: true, URLTemplate: true, New: "item-${1}"}
	compiled, err := ParseRewriteRules([]RawMitmRule{rule})
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(compiled)
	for _, id := range []string{"1", "7"} {
		req, _ := http.NewRequest("GET", "https://example.test/"+id, nil)
		handler.matchRewriteRule(req, nil)
		if req.Header.Get("X-Id") != "item-"+id {
			t.Fatal("stale or missing capture")
		}
	}
	rule = RawMitmRule{Url: `(.*)`, Action: C.Mitm302, New: "https://${1}.example.test/", URLTemplate: true}
	if _, err := ParseRewrite(rule); err == nil {
		t.Fatal("host interpolation not refused")
	}
}
