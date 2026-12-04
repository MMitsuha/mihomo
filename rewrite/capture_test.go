package rewrite

import (
	"bytes"
	"encoding/json"
	"io"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/metacubex/http"
	C "github.com/metacubex/mihomo/constant"
)

func TestCaptureURLPreservesRawQuery(t *testing.T) {
	for _, tc := range []struct{ query, want string }{
		{"z=%2f&flag&&a=a%20b&z=+", "z=%2f&flag&&a=a%20b&z=+"},
		{"x=1&to%6ben=first&p=%2b&token=second&token=third", "x=1&to%6ben=%5Bredacted%5D&p=%2b&token=%5Bredacted%5D&token=%5Bredacted%5D"},
		{"p=1&bad%ZZ=secret", "redacted"},
		{"p=1&bad=secret%ZZ", "redacted"},
		{"p=1;token=secret", "redacted"},
	} {
		u := &url.URL{Scheme: "https", Host: "example.test", Path: "/test", RawQuery: tc.query}
		if got := captureURL(u); got != "https://example.test/test?"+tc.want {
			t.Errorf("captured URL = %q, want query %q", got, tc.want)
		}
	}
}

func TestCaptureSanitizesOriginalAndResult(t *testing.T) {
	req, err := http.NewRequest("GET", "https://user:private@example.test/old?session_token=secret&page=1#private", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer secret")
	req.Header.Set("Cookie", "id=secret")
	req.Header.Set("Referer", "/?access_token=secret")
	req.Header.Set("X-Note", "original")
	rule, err := ParseRewrite(RawMitmRule{Url: "example", Action: C.Mitm302})
	if err != nil {
		t.Fatal(err)
	}
	var event CaptureEvent
	SetCaptureSink(func(e CaptureEvent) { event = e })
	t.Cleanup(func() { SetCaptureSink(nil) })
	capture := newCapture("request", rule, req, nil)
	req.Header.Set("X-Note", "changed")
	res := &http.Response{StatusCode: 302, Proto: "HTTP/1.1", Header: http.Header{
		"Location": {"/new?API_KEY=secret"}, "Set-Cookie": {"id=secret"},
		"Link":    {`</next?access_token=secret>; rel="next", </first>; rel="first"`},
		"Refresh": {`0; URL="/next?session=secret"`},
	}}
	capture.finish(req, res, "redirect")
	data, err := json.Marshal(event)
	if err != nil || strings.Contains(string(data), "secret") || strings.Contains(string(data), "private") {
		t.Fatalf("unredacted capture: %s (%v)", data, err)
	}
	if !strings.Contains(event.URL, "page=1") || !strings.Contains(event.Before.Headers, "original") || !strings.Contains(event.After.StartLine, "302") || !strings.Contains(event.After.Headers, "/new") || event.Timestamp == 0 || event.Action != "302" {
		t.Fatalf("unexpected capture: %#v", event)
	}
}

func TestCaptureBodyPreviewBoundsAndState(t *testing.T) {
	req, _ := http.NewRequest("POST", "https://example.test", strings.NewReader("still readable"))
	rule, _ := ParseRewrite(RawMitmRule{Url: "example", Action: C.MitmRequestBody})
	var event CaptureEvent
	SetCaptureSink(func(e CaptureEvent) { event = e })
	t.Cleanup(func() { SetCaptureSink(nil) })
	c := newCapture("request", rule, req, nil)
	c.finish(req, nil, "unchanged")
	if raw, _ := io.ReadAll(req.Body); string(raw) != "still readable" || event.Before.BodyState != "unread" || event.After.BodyState != "unread" {
		t.Fatalf("capture consumed or misreported the stream")
	}
	c = newCapture("request", rule, req, nil)
	c.body([]byte(strings.Repeat("猫", 6000)), []byte{0, 1, 2})
	c.finish(req, nil, "changed")
	if event.Before.BodyState != "truncated" || len(event.Before.Body) != 16383 || !utf8.ValidString(event.Before.Body) || event.After.Body != "00 01 02" || event.After.BodyState != "binary" {
		t.Fatalf("unexpected body previews (%d, %q, %q)", len(event.Before.Body), event.Before.BodyState, event.After.BodyState)
	}
	c = newCapture("request", rule, req, nil)
	c.body([]byte{}, []byte("hello"))
	c.finish(req, nil, "changed")
	if event.Before.BodyState != "empty" || event.After.Body != "hello" || event.After.BodyState != "text" {
		t.Fatalf("unexpected result for empty/text: %#v", event)
	}
}

func TestCaptureExplicitBinaryRule(t *testing.T) {
	rule, err := ParseRewrite(RawMitmRule{Action: C.MitmResponseJSBinary, Url: "example", Script: "function rewrite(m) { return m; }"})
	if err != nil {
		t.Fatal(err)
	}
	var event CaptureEvent
	SetCaptureSink(func(e CaptureEvent) { event = e })
	t.Cleanup(func() { SetCaptureSink(nil) })
	c := newCapture("response", rule, nil, nil)
	c.body([]byte("ABC"), append(bytes.Repeat([]byte{0xff}, 256), 0x01))
	c.finish(nil, nil, "changed")
	if event.Before.Body != "41 42 43" || event.Before.BodyState != "binary" {
		t.Fatalf("printable binary preview: %#v", event.Before)
	}
	if event.After.BodyState != "binaryTruncated" || len(strings.Fields(event.After.Body)) != 256 || strings.Contains(event.After.Body, "01") {
		t.Fatalf("oversized binary preview: %#v", event.After)
	}
}

func TestCaptureResponseStatusAndProtocol(t *testing.T) {
	req := &http.Request{Proto: "HTTP/2.0"}
	res := &http.Response{StatusCode: 200, Status: "200 Custom"}
	if got := snapshotMessage(req, res).StartLine; got != "HTTP/2.0 200 Custom" {
		t.Fatalf("original status line = %q", got)
	}
	res.StatusCode = 204
	if got := snapshotMessage(req, res).StartLine; got != "HTTP/2.0 204 No Content" {
		t.Fatalf("updated status line = %q", got)
	}
}

func TestDisablingCaptureDropsInflightEvents(t *testing.T) {
	rule, _ := ParseRewrite(RawMitmRule{Action: C.MitmReject})
	SetCaptureSink(func(CaptureEvent) { t.Fatal("event delivered after disabling capture") })
	c := newCapture("request", rule, nil, nil)
	SetCaptureSink(nil)
	c.finish(nil, nil, "test")
	c = newCapture("request", nil, nil, nil)
	if c != nil {
		t.Fatal("disabled sink should skip capture")
	}
	c.body(nil, nil)
	c.finish(nil, nil, "")
}

func TestCaptureKeepsGenerationFromMatchStart(t *testing.T) {
	rule, _ := ParseRewrite(RawMitmRule{Action: C.MitmReject})
	var events []CaptureEvent
	generation := "before-clear"
	SetCaptureCallbacks(func() string { return generation }, func(e CaptureEvent) { events = append(events, e) })
	t.Cleanup(func() { SetCaptureSink(nil) })

	previous := newCapture("request", rule, nil, nil)
	generation = "after-clear"
	current := newCapture("request", rule, nil, nil)
	current.finish(nil, nil, "applied")
	previous.finish(nil, nil, "applied")
	if len(events) != 2 || events[0].Generation != "after-clear" || events[1].Generation != "before-clear" {
		t.Fatalf("generations for matches spanning a clear: %#v", events)
	}
}
