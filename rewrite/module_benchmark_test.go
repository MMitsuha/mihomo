package rewrite

import (
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/metacubex/http"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

func BenchmarkModuleMatch(b *testing.B) {
	for _, n := range []int{100, 1000} {
		raw := make([]RawMitmRule, n)
		for i := range raw {
			raw[i] = RawMitmRule{
				Url:    fmt.Sprintf("^https://bench[.]example[.]org/items/%04d$", i),
				Action: C.MitmReject,
			}
		}
		rules, err := ParseRewriteRules(raw)
		if err != nil {
			b.Fatal(err)
		}
		handler := NewHandler(rules)
		for _, tc := range []struct {
			name string
			id   int
		}{{"first", 0}, {"last", n - 1}, {"miss", n}} {
			b.Run(fmt.Sprintf("%d/%s", n, tc.name), func(b *testing.B) {
				req, err := http.NewRequest("GET", fmt.Sprintf("https://bench.example.org/items/%04d", tc.id), nil)
				if err != nil {
					b.Fatal(err)
				}
				matched, _, found := handler.matchRewriteRule(req, nil)
				if found != (tc.id < n) || found && matched.URLRegx().String() != raw[tc.id].Url {
					b.Fatal("unexpected rule match")
				}
				for b.Loop() {
					handler.matchRewriteRule(req, nil)
				}
			})
		}
	}
}

func BenchmarkModuleBody(b *testing.B) {
	defer log.SetLevel(log.Level())
	log.SetLevel(log.WARNING)
	// Use the same document and output for each implementation. Include the
	// script VM lifecycle, but exclude rule compilation and network transport.
	const prefix = `{"enabled":false,"text":"`
	const suffix = `"}`
	body := prefix + strings.Repeat("x", 4096-len(prefix)-len(suffix)) + suffix
	want := strings.Replace(body, "false", "true", 1)
	pattern := `"enabled":false`
	req, err := http.NewRequest("GET", "https://bench.example.org/items/001", nil)
	if err != nil {
		b.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		raw  RawMitmRule
	}{
		{"regex", RawMitmRule{Action: C.MitmResponseBody, Old: &pattern, New: `"enabled":true`}},
		{"jq", RawMitmRule{Action: C.MitmResponseJSON, New: ".enabled = true"}},
		{"js", RawMitmRule{Action: C.MitmResponseJS, ModuleID: "bench", Script: `function rewrite(r) {
			const item = JSON.parse(r.body)
			item.enabled = true
			r.body = JSON.stringify(item)
			return r
		}`}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			tc.raw.Url = "/items/"
			rule, err := ParseRewrite(tc.raw)
			if err != nil {
				b.Fatal(err)
			}
			run := func() *http.Response {
				res := &http.Response{
					Request: req, StatusCode: 200, ContentLength: int64(len(body)),
					Header: http.Header{"Content-Type": {"application/json"}},
					Body:   io.NopCloser(strings.NewReader(body)),
				}
				var outcome string
				var err error
				if js, ok := rule.(*scriptRule); ok {
					outcome, err = rewriteScriptResponse(req, res, js.program, nil)
				} else {
					outcome, err = rewriteResponseBody(res, rule, nil)
				}
				if err != nil || outcome != outcomeApplied || res.ContentLength != int64(len(want)) {
					b.Fatalf("rewrite failed: %s, %v", outcome, err)
				}
				return res
			}
			res := run()
			data, err := io.ReadAll(res.Body)
			res.Body.Close()
			if err != nil || string(data) != want {
				b.Fatalf("unexpected rewrite output: %v", err)
			}
			for b.Loop() {
				run().Body.Close()
			}
		})
	}
}
