package mitm_test

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"regexp"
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
	}{
		{name: "loopback URL matches", host: local, path: "/settings", wantRequestChange: true, wantResponseChange: true},
		{name: "remote URL matches", host: remote, path: "/settings", wantRequestChange: true, wantResponseChange: true},
		{name: "URL does not match", host: local, path: "/other"},
		{name: "script exception", host: local, path: "/settings", throws: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
		})
	}
}
