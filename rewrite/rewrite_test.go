package rewrite

import (
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"

	C "github.com/metacubex/mihomo/constant"

	"github.com/metacubex/http"
)

func TestRewriteUsesOriginalMatchPositions(t *testing.T) {
	for _, tc := range []struct{ pattern, input, replacement, want string }{
		{"", "a", "-", "-a-"},
		{" x ", "a x b", "", "ab"},
		{"(?<=tag )猫", "猫 tag 猫", "dog", "猫 tag dog"},
		{"x", "xx", "xy", "xyxy"},
		{"(?=b)", "ab", "x", "axb"},
		{"(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)", "abcdefghij", "$10$1", "ja"},
		{"(.*):(.*)", "$2:end", "$1", "$2"},
	} {
		rule, err := ParseRewrite(RawMitmRule{Action: C.MitmResponseBody, Old: &tc.pattern, New: tc.replacement})
		if err != nil {
			t.Fatal(err)
		}
		if got := rule.ReplaceSubPayload(tc.input); got != tc.want {
			t.Errorf("%q on %q: got %q, want %q", tc.pattern, tc.input, got, tc.want)
		}
	}
	rule, err := ParseRewrite(RawMitmRule{Action: C.MitmResponseBody, New: "replaced"})
	if err != nil {
		t.Fatal(err)
	}
	if got := rule.ReplaceSubPayload("line one\nline two"); got != "replaced" {
		t.Errorf("default pattern produced %q", got)
	}
	redirect, err := ParseRewrite(RawMitmRule{Action: C.Mitm302, New: "/$10/$1/$2"})
	if err != nil {
		t.Fatal(err)
	}
	if got := redirect.ReplaceURLPayload([]string{"", "$2", "end", "", "", "", "", "", "", "", "ten"}); got != "/ten/$2/end" {
		t.Errorf("redirect with numbered groups produced %q", got)
	}
}

func TestRewriteResponseBodyPreservesWireRepresentation(t *testing.T) {
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	if _, err := io.WriteString(gz, "before"); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	pattern := "before"
	rule, err := ParseRewrite(RawMitmRule{Action: C.MitmResponseBody, Old: &pattern, New: "after"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, coding, wire, want, wantCoding string }{
		{"gzip", "gzip", compressed.String(), "after", ""},
		{"unsupported", "br", "opaque bytes", "opaque bytes", "br"},
		{"stacked", "gzip, br", "opaque bytes", "opaque bytes", "gzip, br"},
		{"invalid gzip", "gzip", "invalid gzip data", "invalid gzip data", "gzip"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := &http.Response{Header: http.Header{}, Body: io.NopCloser(strings.NewReader(tc.wire)), ContentLength: int64(len(tc.wire))}
			res.Header.Set("Content-Type", "text/plain")
			res.Header.Set("Content-Encoding", tc.coding)
			if _, err := rewriteResponseBody(res, rule); err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			got, err := io.ReadAll(res.Body)
			if err != nil || string(got) != tc.want || res.Header.Get("Content-Encoding") != tc.wantCoding || res.ContentLength != int64(len(tc.want)) {
				t.Errorf("body %q, coding %q, length %d, error %v", got, res.Header.Get("Content-Encoding"), res.ContentLength, err)
			}
		})
	}
}

func TestResponseBodyLimitPreservesWholeStream(t *testing.T) {
	payload := strings.Repeat("x", maxRewriteBodySize+100)
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	if _, err := io.WriteString(gz, payload); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	rule, err := ParseRewrite(RawMitmRule{Action: C.MitmResponseBody, New: "small"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, wire, coding string
		length             int64
	}{
		{"known length", payload, "", int64(len(payload))},
		{"unknown length", payload, "", -1},
		{"decoded length", compressed.String(), "gzip", int64(compressed.Len())},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := &http.Response{Body: io.NopCloser(strings.NewReader(tc.wire)), ContentLength: tc.length, Header: http.Header{}}
			res.Header.Set("Content-Type", "text/plain")
			res.Header.Set("Content-Encoding", tc.coding)
			changed, err := rewriteResponseBody(res, rule)
			if changed || err != nil {
				t.Fatalf("changed %t, error %v", changed, err)
			}
			defer res.Body.Close()
			data, err := io.ReadAll(res.Body)
			if err != nil || string(data) != tc.wire || res.ContentLength != tc.length || res.Header.Get("Content-Encoding") != tc.coding {
				t.Fatalf("forwarded %d of %d wire bytes, error %v", len(data), len(tc.wire), err)
			}
		})
	}
}

func TestRewriteURLPayloadBackReference(t *testing.T) {
	rule, err := ParseRewrite(RawMitmRule{
		Url:    `^https?://api\.example\.com/v1/(.*)`,
		Action: C.Mitm302,
		New:    `https://api.example.com/v2/$1`,
	})
	if err != nil {
		t.Fatal(err)
	}

	match, err := rule.URLRegx().FindStringMatch("https://api.example.com/v1/users/42")
	if err != nil {
		t.Fatal(err)
	}

	var groups []string
	for _, group := range match.Groups() {
		groups = append(groups, group.String())
	}

	got := rule.ReplaceURLPayload(groups)
	want := "https://api.example.com/v2/users/42"
	if got != want {
		t.Fatalf("expected %q, got %q", want, got)
	}
}

func TestRewriteSubPayloadBackReferences(t *testing.T) {
	old := `name=(\w+),score=(\d+)`
	rule, err := ParseRewrite(RawMitmRule{
		Url:    `^https?://example\.com/score`,
		Action: C.MitmResponseBody,
		Old:    &old,
		New:    `score=$2,name=$1`,
	})
	if err != nil {
		t.Fatal(err)
	}

	got := rule.ReplaceSubPayload("name=alice,score=7;name=bob,score=9")
	want := "score=7,name=alice;score=9,name=bob"
	if got != want {
		t.Fatalf("expected %q, got %q", want, got)
	}
}

func TestRewriteBodyMultilineRegexKeepsFollowingLines(t *testing.T) {
	old := `(?m)^loc=.*$`
	rule, err := ParseRewrite(RawMitmRule{
		Url:    `^https?://crypto\.cloudflare\.com/cdn-cgi/trace`,
		Action: C.MitmResponseBody,
		Old:    &old,
		New:    `loc=AWA`,
	})
	if err != nil {
		t.Fatal(err)
	}

	got := rule.ReplaceSubPayload("http=http/2\nloc=US\ntls=TLSv1.3\nsni=plaintext")
	want := "http=http/2\nloc=AWA\ntls=TLSv1.3\nsni=plaintext"
	if got != want {
		t.Fatalf("expected %q, got %q", want, got)
	}
}

func TestCanRewriteBodyTextLikeContentType(t *testing.T) {
	if !CanRewriteBody(12, "application/json; charset=utf-8") {
		t.Fatal("expected json body to be rewriteable")
	}
	if CanRewriteBody(-1, "application/json") {
		t.Fatal("expected request body with unknown content length to be rejected")
	}
	if !CanRewriteResponseBody(-1, "text/plain") {
		t.Fatal("expected response body with unknown content length to be rewriteable")
	}
	if CanRewriteResponseBody(0, "text/plain") {
		t.Fatal("expected empty response body to be rejected")
	}
	if CanRewriteBody(12, "application/octet-stream") {
		t.Fatal("expected binary content type to be rejected")
	}
}

func TestRewriteHeaderKeepsUnmatchedHeaders(t *testing.T) {
	old := `User-Agent: .*`
	rule, err := ParseRewrite(RawMitmRule{
		Url:    `^https?://example\.com/.*`,
		Action: C.MitmRequestHeader,
		Old:    &old,
		New:    `User-Agent: mihomo-mitm`,
	})
	if err != nil {
		t.Fatal(err)
	}

	header := http.Header{}
	header.Set("User-Agent", "original")
	header.Set("Accept", "application/json")

	if !rewriteHeader(header, rule) {
		t.Fatal("expected header rewrite to apply")
	}
	if got := header.Get("User-Agent"); got != "mihomo-mitm" {
		t.Fatalf("expected rewritten user-agent, got %q", got)
	}
	if got := header.Get("Accept"); got != "application/json" {
		t.Fatalf("expected unmatched Accept header to be preserved, got %q", got)
	}
}

func TestRewriteDeletingHeaderKeepsFollowingFields(t *testing.T) {
	pattern := "X-Drop: .*"
	rule, err := ParseRewrite(RawMitmRule{Action: C.MitmRequestHeader, Old: &pattern})
	if err != nil {
		t.Fatal(err)
	}
	header := http.Header{"X-Before": {"one"}, "X-Drop": {"two"}, "X-Keep": {"three", "four"}}
	if !rewriteHeader(header, rule) || header.Get("X-Drop") != "" || header.Get("X-Before") != "one" ||
		strings.Join(header.Values("X-Keep"), ",") != "three,four" {
		t.Fatalf("unexpected fields after deletion: %v", header)
	}
}
