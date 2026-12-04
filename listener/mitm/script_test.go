package mitm_test

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/http"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/mitm"
	"github.com/metacubex/mihomo/rewrite"
)

func TestScriptRulesOnHTTPExchange(t *testing.T) {
	const request = `function rewrite(message) {
		message.headers["X-Mode"] = ["updated"];
		message.body = message.body.toUpperCase() + "!";
		return message;
	}`
	const response = `function rewrite(message) {
		message.headers["X-Stage"] = ["updated"];
		message.body = message.body + " (" + message.status + ")";
		message.status = 201;
		return message;
	}`
	const fail = `function rewrite(message) {
		message.headers["X-Mode"] = ["partial"];
		message.headers["X-Stage"] = ["partial"];
		message.body = "partial";
		throw new Error("script error");
	}`

	const local, remote = "127.0.0.1", "widgets.test"
	for _, tc := range []struct {
		name, host, path                              string
		throws, wantRequestChange, wantResponseChange bool
		wantOutcome                                   string
	}{
		{name: "loopback URL matches", host: local, path: "/settings", wantRequestChange: true, wantResponseChange: true, wantOutcome: "applied"},
		{name: "remote URL matches", host: remote, path: "/settings", wantRequestChange: true, wantResponseChange: true, wantOutcome: "applied"},
		{name: "URL does not match", host: local, path: "/other"},
		{name: "script exception", host: local, path: "/settings", throws: true, wantOutcome: "failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			events := make(chan rewrite.CaptureEvent, 4)
			rewrite.SetCaptureSink(func(e rewrite.CaptureEvent) { events <- e })
			t.Cleanup(func() { rewrite.SetCaptureSink(nil) })
			requestScript, responseScript := request, response
			if tc.throws {
				requestScript, responseScript = fail, fail
			}
			matched := "^http://" + regexp.QuoteMeta(tc.host) + "/settings$"
			rules, err := rewrite.ParseRewriteRules([]rewrite.RawMitmRule{
				{Url: matched, Action: C.MitmRequestJS, Script: requestScript},
				{Url: matched, Action: C.MitmResponseJS, Script: responseScript},
			})
			if err != nil {
				t.Fatal(err)
			}

			wantRequest, wantMode := "blue", "original"
			if tc.wantRequestChange {
				wantRequest, wantMode = "BLUE!", "updated"
			}
			upstream := tunnelFunc(func(conn net.Conn, _ *C.Metadata) {
				defer conn.Close()
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					t.Error(err)
					return
				}
				body, err := io.ReadAll(req.Body)
				req.Body.Close()
				if err != nil || string(body) != wantRequest || req.ContentLength != int64(len(wantRequest)) || req.Header.Get("X-Mode") != wantMode {
					t.Errorf("upstream received body %q, length %d, X-Mode %q, error %v", body, req.ContentLength, req.Header.Get("X-Mode"), err)
				}
				_, err = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nX-Stage: original\r\nConnection: close\r\n\r\ntheme")
				if err != nil {
					t.Error(err)
				}
			})

			client, server := net.Pipe()
			defer client.Close()
			client.SetDeadline(time.Now().Add(5 * time.Second))
			target := &C.Metadata{Host: tc.host, DstPort: 80}
			go mitm.HandleConn(server, target, upstream, &mitm.Option{Handler: rewrite.NewHandler(rules)})
			_, err = fmt.Fprintf(client, "POST %s HTTP/1.1\r\nHost: %s\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nX-Mode: original\r\n\r\nblue", tc.path, tc.host)
			if err != nil {
				t.Fatal(err)
			}
			res, err := http.ReadResponse(bufio.NewReader(client), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			wantResponse, wantStage, wantStatus := "theme", "original", 200
			if tc.wantResponseChange {
				wantResponse, wantStage, wantStatus = "theme (200)", "updated", 201
			}
			body, err := io.ReadAll(res.Body)
			if err != nil || string(body) != wantResponse || res.ContentLength != int64(len(wantResponse)) {
				t.Errorf("client received body %q, length %d, error %v", body, res.ContentLength, err)
			}
			if res.StatusCode != wantStatus || res.Header.Get("X-Stage") != wantStage || res.Header.Get("X-Mode") != "" {
				t.Errorf("client received status %d, headers %v", res.StatusCode, res.Header)
			}
			if tc.wantOutcome == "" {
				if len(events) != 0 {
					t.Fatal("an unmatched exchange emitted a rewrite capture")
				}
				return
			}
			if len(events) != 2 {
				t.Fatalf("expected request and response captures, got %d", len(events))
			}
			for _, want := range []struct{ phase, original, modified, header, value string }{
				{"request", "blue", wantRequest, "X-Mode", wantMode},
				{"response", "theme", wantResponse, "X-Stage", wantStage},
			} {
				e := <-events
				if e.Phase != want.phase || e.Action != want.phase+"-js" || e.Outcome != tc.wantOutcome ||
					e.Rule != matched || e.URL != "http://"+tc.host+tc.path {
					t.Errorf("unexpected capture metadata: %+v", e)
				}
				if e.Before.Body != want.original || e.After.Body != want.modified ||
					e.Before.BodyState != "text" || e.After.BodyState != "text" ||
					!strings.Contains(e.Before.Headers, want.header+": original") ||
					!strings.Contains(e.After.Headers, want.header+": "+want.value) {
					t.Errorf("unexpected %s snapshots: before=%+v after=%+v", want.phase, e.Before, e.After)
				}
				if want.phase == "response" && (!strings.Contains(e.Before.StartLine, " 200 ") ||
					!strings.Contains(e.After.StartLine, fmt.Sprintf(" %d ", wantStatus))) {
					t.Errorf("unexpected status lines %q -> %q", e.Before.StartLine, e.After.StartLine)
				}
			}
		})
	}
}

func TestRejectCaptureDoesNotWaitForRequestBody(t *testing.T) {
	rules, err := rewrite.ParseRewriteRules([]rewrite.RawMitmRule{{Url: "/settings$", Action: C.MitmRejectDict}})
	if err != nil {
		t.Fatal(err)
	}
	events := make(chan rewrite.CaptureEvent, 1)
	rewrite.SetCaptureSink(func(e rewrite.CaptureEvent) { events <- e })
	t.Cleanup(func() { rewrite.SetCaptureSink(nil) })
	client, server := net.Pipe()
	defer client.Close()
	client.SetDeadline(time.Now().Add(3 * time.Second))
	go mitm.HandleConn(server, &C.Metadata{}, nil, &mitm.Option{Handler: rewrite.NewHandler(rules)})
	// The client waits for a local response before sending its upload.
	if _, err := io.WriteString(client, "POST /settings HTTP/1.1\r\nHost: widgets.test\r\nContent-Length: 4096\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil || string(body) != "{}" {
		t.Fatalf("generated response %q, %v", body, err)
	}
	select {
	case e := <-events:
		if e.Phase != "request" || e.Action != "reject-dict" || e.Outcome != "applied" ||
			!strings.HasPrefix(e.Before.StartLine, "POST ") || e.Before.BodyState != "unread" ||
			!strings.Contains(e.After.StartLine, " 200 ") || e.After.Body != "{}" || e.After.BodyState != "text" {
			t.Fatalf("unexpected local rejection capture %+v", e)
		}
	default:
		t.Fatal("local rejection did not emit a rewrite capture")
	}
}
