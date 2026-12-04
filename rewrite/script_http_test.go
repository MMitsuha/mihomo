package rewrite

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/mihomo/log"
)

func TestScriptExecutionLog(t *testing.T) {
	for _, tc := range []struct {
		name, action, script, outcome string
		level                         log.LogLevel
	}{
		{"applied", "request-js", `m.method = "PUT"; return m`, "applied changes", log.INFO},
		{"unchanged", "response-js", "return m", "completed without changes", log.INFO},
		{"exception", "request-js", "throw m.body", "JavaScript execution failed", log.WARNING},
		{"timeout", "response-js", "while (true) {}", "JavaScript execution timed out", log.WARNING},
		{"invalid", "response-js", `m.status = 799; return m`, "rejected: disallowed response URL or status", log.WARNING},
		{"skipped", "request-js", "return m", "skipped: unsupported request", log.DEBUG},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := testScriptRequest(t, "private body")
			req.URL.Host = "log.example"
			req.URL.RawQuery = "token=secret"
			req.Header.Set("Authorization", "secret")
			if tc.name == "skipped" {
				req.Method = http.MethodConnect
			}
			program := httpScript(t, tc.script)
			sub := log.Subscribe()
			defer log.UnSubscribe(sub)
			var err error
			if tc.action == "request-js" {
				_, err = rewriteScriptRequest(req, program, nil)
			} else {
				res := &http.Response{StatusCode: 200, Header: req.Header.Clone(), Body: http.NoBody}
				_, err = rewriteScriptResponse(req, res, program, nil)
			}
			if err != nil {
				t.Fatal(err)
			}
			want := "[MITM] " + tc.action + " log.example: " + tc.outcome
			select {
			case event := <-sub:
				if event.LogLevel != tc.level || event.Payload != want {
					t.Fatalf("expected %s %q, got %+v", tc.level, want, event)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("missing log %q", want)
			}
		})
	}
}

func httpScript(t *testing.T, body string) *scriptProgram {
	t.Helper()
	program, err := compileScript("function rewrite(m) {" + body + "}")
	if err != nil {
		t.Fatal(err)
	}
	return program
}

func testScriptRequest(t *testing.T, body string) *http.Request {
	t.Helper()
	req, err := http.NewRequest("POST", "http://localhost:8888/settings", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "text/plain")
	return req
}

func TestScriptRequestRewrite(t *testing.T) {
	req := testScriptRequest(t, "before")
	req.Header["X-Multi"] = []string{"one", "two"}
	script := httpScript(t, `m.method = "PUT"; m.url += "?preview=1"; m.body += " 猫"; m.headers["X-Multi"].push("three"); return m`)
	outcome, err := rewriteScriptRequest(req, script, nil)
	if err != nil || outcome != outcomeApplied {
		t.Fatalf("rewrite: %v %v", outcome, err)
	}
	got, err := io.ReadAll(req.Body)
	if err != nil || string(got) != "before 猫" || int64(len(got)) != req.ContentLength ||
		req.Header.Get("Content-Length") != "10" || req.URL.RawQuery != "preview=1" || req.Method != "PUT" ||
		len(req.Header.Values("X-Multi")) != 3 {
		t.Fatalf("invalid request after rewrite: %+v, body %q, error %v", req, got, err)
	}
	if req.GetBody != nil {
		b, err := req.GetBody()
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()
		copy, err := io.ReadAll(b)
		if err != nil || string(copy) != string(got) {
			t.Fatal("retry would use a different body")
		}
	}
}

func TestInvalidScriptRequestIsAtomic(t *testing.T) {
	for _, statement := range []string{
		`m.url = "https://localhost:8888/changed"`,
		`m.method = "CONNECT"`,
		`m.headers["Bad Header"] = ["x"]`,
		`m.headers["X-Bad"] = ["a\r\nb"]`,
		`m.headers["Host"] = ["other"]`,
		`m.headers["transfer-encoding"] = ["chunked"]`,
		`throw new Error("input failure")`,
	} {
		req := testScriptRequest(t, "original")
		script := httpScript(t, `m.body = "changed"; m.headers["X-Changed"] = ["1"]; `+statement+"; return m")
		outcome, err := rewriteScriptRequest(req, script, nil)
		b, readErr := io.ReadAll(req.Body)
		if outcome == outcomeApplied || err != nil || readErr != nil || string(b) != "original" || req.Header.Get("X-Changed") != "" || req.Method != "POST" {
			t.Fatalf("%s: outcome %s, body %q, error %v/%v", statement, outcome, b, err, readErr)
		}
	}
}

func TestScriptResponseWireBody(t *testing.T) {
	var wire bytes.Buffer
	gz := gzip.NewWriter(&wire)
	_, _ = gz.Write([]byte("before"))
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, script, want string
		status             int
		gzip               bool
	}{
		{"body", `m.body = "猫"; m.status = 201; return m`, "猫", 201, false},
		{"headers only", `m.headers["Set-Cookie"].push("b=2"); return m`, wire.String(), 200, true},
		{"invalid", `m.status=204; return m`, wire.String(), 200, true},
		{"response url", `m.url = "http://localhost/other"; return m`, wire.String(), 200, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := testScriptRequest(t, "")
			res := &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(wire.String())), ContentLength: -1, TransferEncoding: []string{"chunked"}, Header: http.Header{"Content-Encoding": {"gzip"}, "Content-Type": {"text/plain"}, "Set-Cookie": {"a=1"}}}
			_, err := rewriteScriptResponse(req, res, httpScript(t, tc.script), nil)
			b, readErr := io.ReadAll(res.Body)
			enc := res.Header.Get("Content-Encoding")
			if err != nil || readErr != nil || string(b) != tc.want || (enc == "gzip") != tc.gzip || res.StatusCode != tc.status {
				t.Fatalf("response %q, encoding %s status %d, error %v/%v", b, enc, res.StatusCode, err, readErr)
			}
			if tc.gzip && (res.ContentLength != -1 || !reflect.DeepEqual(res.TransferEncoding, []string{"chunked"})) {
				t.Fatal("framing changed")
			}
			if tc.name == "headers only" && len(res.Header.Values("Set-Cookie")) != 2 {
				t.Fatal("lost repeated headers")
			}
			if !tc.gzip && (res.ContentLength != 3 || res.Status != "201 Created" || len(res.TransferEncoding) != 0) {
				t.Fatal("stale framing or status")
			}
		})
	}
}

func TestScriptResponseBodyEligibility(t *testing.T) {
	for _, tc := range []struct{ contentType, body string }{
		{"text/plain", strings.Repeat("x", maxRewriteBodySize+7)},
		{"text/plain", "\xff"},
		{"text/event-stream", "data: first\n"},
		{"application/octet-stream", "arbitrary"},
	} {
		req := testScriptRequest(t, "")
		source := &countedBody{Reader: strings.NewReader(tc.body)}
		res := &http.Response{StatusCode: 200, Body: source, ContentLength: -1, Header: http.Header{"Content-Type": {tc.contentType}}}
		outcome, err := rewriteScriptResponse(req, res, httpScript(t, `m.body = "smaller"; m.status = 201; return m`), nil)
		b, readErr := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if err != nil || readErr != nil || outcome == outcomeApplied || string(b) != tc.body || source.closes != 1 {
			t.Fatalf("type %s size %d: outcome %s forwarded %d, closes %d error %v/%v", tc.contentType, len(tc.body), outcome, len(b), source.closes, err, readErr)
		}
	}
}

func TestScriptResponseWithoutBody(t *testing.T) {
	req := testScriptRequest(t, "")
	for _, tc := range []struct {
		name, method, script string
		old, status          int
		length               int64
	}{
		{"conditional to empty OK", "GET", `m.status = 200; return m`, 304, 200, 0},
		{"conditional to OK with text", "GET", `m.status = 200; m.body = "new"; return m`, 304, 200, 3},
		{"head metadata", "HEAD", `m.headers["X-Note"] = ["a"]; return m`, 200, 200, 42},
		{"illegal HEAD body", "HEAD", `m.body = "new"; m.status = 201; return m`, 200, 200, 42},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req.Method = tc.method
			res := &http.Response{StatusCode: tc.old, Body: http.NoBody, ContentLength: 42, Header: http.Header{"Content-Length": {"42"}}}
			_, err := rewriteScriptResponse(req, res, httpScript(t, tc.script), nil)
			if err != nil || res.StatusCode != tc.status || res.ContentLength != tc.length {
				t.Fatalf("status %d length %d error %v", res.StatusCode, res.ContentLength, err)
			}
		})
	}
}

func holdScriptSlots(t *testing.T, count int) func() {
	t.Helper()
	held := 0
	for i := 0; i < count; i++ {
		if !reserveScriptSlot(context.Background()) {
			for ; held > 0; held-- {
				releaseScriptSlot()
			}
			t.Fatalf("could not reserve script slot %d of %d", i+1, count)
		}
		held++
	}
	return func() {
		for ; held > 0; held-- {
			releaseScriptSlot()
		}
	}
}

func TestScriptSlotPreservesQueuedStreams(t *testing.T) {
	program := httpScript(t, `m.body = "updated"; return m`)
	req := testScriptRequest(t, "original")
	release := holdScriptSlots(t, scriptSlotCount)
	defer release()

	original := req.Body
	outcome, err := rewriteScriptRequest(req, program, nil)
	if err != nil || outcome == outcomeApplied || req.Body != original {
		t.Fatal("queued request consumed its body")
	}
	ctx, cancel := context.WithCancel(req.Context())
	cancel()
	res := &http.Response{StatusCode: 200, Header: req.Header.Clone(), Body: original, ContentLength: req.ContentLength}
	outcome, err = rewriteScriptResponse(req.WithContext(ctx), res, program, nil)
	if err != nil || outcome == outcomeApplied || res.Body != original {
		t.Fatal("canceled response consumed its body")
	}

	release()
	outcome, err = rewriteScriptRequest(req, program, nil)
	if err != nil || outcome != outcomeApplied {
		t.Fatalf("slot was not reusable: outcome %s, error %v", outcome, err)
	}
}

func TestScriptSlotLimit(t *testing.T) {
	held := 0
	defer func() {
		for ; held > 0; held-- {
			releaseScriptSlot()
		}
	}()
	for i := 0; i < scriptSlotCount; i++ {
		if !reserveScriptSlot(context.Background()) {
			t.Fatalf("could not reserve script slot %d of %d", i+1, scriptSlotCount)
		}
		held++
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if reserveScriptSlot(ctx) {
		t.Fatal("reserved more script slots than the limit")
	}

	releaseScriptSlot()
	held--
	if !reserveScriptSlot(context.Background()) {
		t.Fatal("released slot was not reusable")
	}
	held++
}
