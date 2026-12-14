package rewrite

import (
	"io"
	"strings"
	"testing"

	"github.com/metacubex/http"
	C "github.com/metacubex/mihomo/constant"
)

func TestLocalReplyValidation(t *testing.T) {
	for _, rule := range []RawMitmRule{
		{Status: 101}, {Status: 600}, {Status: 204, New: "bad"},
		{Headers: map[string]string{"content-length": "2048"}},
		{Headers: map[string]string{"X-Rule": "one\r\nOther: injected"}},
		{Headers: map[string]string{"X-Rule": "one", "x-rule": "two"}},
		{New: strings.Repeat("x", maxRewriteBodySize+1)},
	} {
		rule.Url, rule.Action = "/settings", C.MitmLocalResponse
		if _, err := ParseRewrite(rule); err == nil {
			t.Errorf("accepted invalid local response status=%d headers=%v bytes=%d", rule.Status, rule.Headers, len(rule.New))
		}
	}
	raw, err := ParseRewrite(RawMitmRule{Url: "/settings", Action: C.MitmLocalResponse})
	if err != nil || raw.(*localRule).status != http.StatusOK {
		t.Errorf("expected default 200; got %+v, %v", raw, err)
	}
}

func TestConditionalHeaderValidation(t *testing.T) {
	for _, rule := range []RawMitmRule{
		{Action: C.MitmRequestBody, Continue: true},
		{Action: C.MitmRequestHeader, Operation: "add", Header: "X-Extra", New: "one\r\nX-Injected: yes"},
		{Action: C.MitmResponseHeader, Operation: "set", Header: "content-length", New: "100"},
		{Action: C.MitmRequestHeader, Operation: "delete", Header: "Host"},
		{Action: C.MitmResponseHeader, Operation: "replace-regex", Header: "X-Key"},
		{Action: C.MitmRequestHeader, Operation: "unknown", Header: "X-Key"},
		{Action: C.MitmReject, Method: "GET POST"},
		{Action: C.MitmReject, ResponseStatus: 403},
		{Action: C.MitmReject, ResponseHeaders: map[string]string{"X-Key": "test"}},
		{Action: C.MitmResponseBody, ResponseStatus: 600},
		{Action: C.MitmResponseHeader, RequestHeaders: map[string]string{"X-Key": "("}},
		{Action: C.MitmResponseBody, ResponseHeaders: map[string]string{"X-Key": "one", "x-key": "two"}},
	} {
		if _, err := ParseRewrite(rule); err == nil {
			t.Errorf("accepted invalid rule %+v", rule)
		}
	}
}

func TestTransparentBoundaries(t *testing.T) {
	for _, target := range []string{
		"http://user:pass@service.test", "file:///path", "http://$1/path", "https://example.test:65536/",
		"http://127.0.0.1/", "http://[::1]/", "http://10.1.2.3/", "http://localhost/", "http://mitm.clash/",
	} {
		if _, err := ParseRewrite(RawMitmRule{Url: "/settings", Action: C.MitmTransparent, New: target}); err == nil {
			t.Errorf("accepted %q", target)
		}
	}
	req, _ := http.NewRequest("POST", "https://origin.test/v1", strings.NewReader("private"))
	req.Header.Set("Authorization", "original")
	for _, target := range []string{"https://other.test/v2", "http://origin.test/v2"} {
		if transparentRewrite(req, target) != outcomeSkipped || req.URL.Path != "/v1" || req.Header.Get("Authorization") != "original" {
			t.Errorf("unsafe or partial request modification for %s", target)
		}
	}
	if transparentRewrite(req, "https://origin.test/v2") != outcomeApplied || req.Header.Get("Authorization") != "original" {
		t.Fatal("same-origin rewrite should preserve headers")
	}
}

func TestJSONRuleValidation(t *testing.T) {
	for _, expression := range []string{
		".a =", "env", "include \"other\"; .", "def f: f; f", "range(1; 20)", "repeat(0)", ".[99999999] = 1",
		`"x" * 999999999`, `[range(1; 999999999)]`, strings.Repeat(".", 8193),
	} {
		if _, err := ParseRewrite(RawMitmRule{Url: "/settings", Action: C.MitmResponseJSON, New: expression}); err == nil {
			t.Errorf("accepted unsupported jq expression %.32q", expression)
		}
	}
}

func TestJSONRewriteAndPassThrough(t *testing.T) {
	for _, tc := range []struct {
		expression, body, want, outcome string
	}{
		{`.items |= map(select(.ad != true))`, `{"items":[{"ad":true},{"id":1}]}`, `{"items":[{"id":1}]}`, outcomeApplied},
		{`if .items then .items |= map(select(.type | test("^ad";"i") | not)) else . end`, `{"items":[{"type":"AdBanner"},{"type":"post"}]}`, `{"items":[{"type":"post"}]}`, outcomeApplied},
		{`.items |= map(if .type == "ad" then empty elif .pinned then .name = "top" else . end)`, `{"items":[{"type":"ad"},{"pinned":true}]}`, `{"items":[{"name":"top","pinned":true}]}`, outcomeApplied},
		{`.items |= .[0:2] | .meta = {done:true, total:2}`, `{"items":[1,2,3]}`, `{"items":[1,2],"meta":{"done":true,"total":2}}`, outcomeApplied},
		{`del(.items[] | select(.label | contains("promo")))`, `{"items":[{"label":"promotion"},{"label":"article"}]}`, `{"items":[{"label":"article"}]}`, outcomeApplied},
		{`del(.a, .b)`, `{"a":1,"b":2,"c":3}`, `{"c":3}`, outcomeApplied},
		{`.enabled = false`, `{"enabled":true}`, `{"enabled":false}`, outcomeApplied},
		{`.labels = ["one","two"]`, `{}`, `{"labels":["one","two"]}`, outcomeApplied},
		{`.[]`, `[1, 2]`, `[1, 2]`, outcomeSkipped},
		{`empty`, `{"a":1}`, `{"a":1}`, outcomeSkipped},
		{`del(.debug)`, `not JSON`, `not JSON`, outcomeSkipped},
		{`del(.debug)`, `{} {}`, `{} {}`, outcomeSkipped},
		{`.items |= map(select(.ad != true))`, `{"items":123}`, `{"items":123}`, outcomeSkipped},
	} {
		rule, err := ParseRewrite(RawMitmRule{Url: "/settings", Action: C.MitmResponseJSON, New: tc.expression})
		if err != nil {
			t.Errorf("parse %s: %v", tc.expression, err)
			continue
		}
		body := io.NopCloser(strings.NewReader(tc.body))
		_, outcome, err := rewriteBody(&body, int64(len(tc.body)), "", rule, nil)
		got, readErr := io.ReadAll(body)
		body.Close()
		if err != nil || readErr != nil || string(got) != tc.want || outcome != tc.outcome {
			t.Errorf("%s: body=%q outcome=%s err=%v readErr=%v", tc.expression, got, outcome, err, readErr)
		}
	}
}

func TestJSONResponseBudgetAndMediaType(t *testing.T) {
	for _, tc := range []struct{ expression, input, want, outcome string }{
		{`del(.private)`, `{"private":true}`, "{}", outcomeApplied},
		{`map("` + strings.Repeat("s", 2048) + `")`, "[" + strings.Repeat("1,", 512) + "1]", "[" + strings.Repeat("1,", 512) + "1]", outcomeSkipped},
	} {
		rule, err := ParseRewrite(RawMitmRule{Url: "/items", Action: C.MitmResponseJSON, New: tc.expression})
		if err != nil {
			t.Fatal(err)
		}
		res := &http.Response{StatusCode: 200, ContentLength: int64(len(tc.input)), Body: io.NopCloser(strings.NewReader(tc.input)),
			Header: http.Header{"Content-Type": {"application/vnd.example+json; charset=utf-8"}}}
		outcome, err := rewriteResponseBody(res, rule, nil)
		body, readErr := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || readErr != nil || outcome != tc.outcome || string(body) != tc.want {
			t.Errorf("outcome=%s, length=%d, err=%v, readErr=%v", outcome, len(body), err, readErr)
		}
	}
}
