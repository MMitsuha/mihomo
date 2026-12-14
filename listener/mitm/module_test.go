package mitm_test

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/metacubex/http"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/mitm"
	"github.com/metacubex/mihomo/rewrite"
)

func TestModuleHTTPExchange(t *testing.T) {
	const input = `{"n":1234567890123456789,"debug":true}`
	const output = `{"items":[{"name":"first"},{"name":"second"}],"debug":true}`
	const request = "%s /v1/42 HTTP/1.1\r\nHost: widgets.test\r\nContent-Type: application/json\r\nCookie: session=private\r\nAuthorization: private\r\nContent-Length: %d\r\n\r\n%s"
	for _, tc := range []struct {
		name                         string
		rules                        []rewrite.RawMitmRule
		host, path, upload, download string
	}{
		{"local", []rewrite.RawMitmRule{
			{Url: "/v1/", Action: C.MitmLocalResponse, Status: 201, Headers: map[string]string{"X-Mode": "local"}, New: "saved"},
		}, "", "", "", "saved"},
		{"transparent", []rewrite.RawMitmRule{
			{Url: "/v1/(.*)$", Action: C.MitmTransparent, New: "http://replacement.test:8080/v2/$1"},
		}, "replacement.test:8080", "/v2/42", "", output},
		{"JSON", []rewrite.RawMitmRule{
			{Url: "/v1/", Action: C.MitmRequestJSON, New: "del(.debug)"},
			{Url: "/v1/", Action: C.MitmResponseJSON, New: `del(.debug) | .items[0].name = "updated"`},
		}, "widgets.test", "/v1/42", `{"n":1234567890123456789}`, `{"items":[{"name":"updated"},{"name":"second"}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rules, err := rewrite.ParseRewriteRules(tc.rules)
			if err != nil {
				t.Fatal(err)
			}
			upstream := tunnelFunc(func(conn net.Conn, meta *C.Metadata) {
				defer conn.Close()
				if tc.host == "" {
					t.Error("local response dialed upstream")
					return
				}
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					t.Error(err)
					return
				}
				defer req.Body.Close()
				body, err := io.ReadAll(req.Body)
				if err != nil || string(body) != tc.upload || req.Host != tc.host || req.RequestURI != tc.path {
					t.Errorf("unexpected request: %s %s %q, %v", req.Host, req.RequestURI, body, err)
				}
				if tc.host != "widgets.test" {
					if meta.RemoteAddress() != tc.host || req.Header.Get("Cookie") != "" || req.Header.Get("Authorization") != "" {
						t.Errorf("incorrect route or leaked credentials: %s %v", meta.RemoteAddress(), req.Header)
					}
				}
				fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(output), output)
			})
			client, server := net.Pipe()
			defer client.Close()
			client.SetDeadline(time.Now().Add(5 * time.Second))
			go mitm.HandleConn(server, &C.Metadata{Host: "widgets.test", DstPort: 80}, upstream, &mitm.Option{Handler: rewrite.NewHandler(rules)})
			method, payload := "POST", input
			if tc.name == "transparent" {
				method, payload = "GET", ""
			}
			if _, err := fmt.Fprintf(client, request, method, len(payload), payload); err != nil {
				t.Fatal(err)
			}
			res, err := http.ReadResponse(bufio.NewReader(client), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			got, err := io.ReadAll(res.Body)
			if err != nil || string(got) != tc.download || res.ContentLength != int64(len(tc.download)) {
				t.Fatalf("unexpected response %q, %v", got, err)
			}
			if tc.host == "" && (res.StatusCode != 201 || res.Header.Get("X-Mode") != "local") {
				t.Errorf("unexpected local response %d %v", res.StatusCode, res.Header)
			}
		})
	}
}

func TestRepeatedScriptReplyReleasesUploads(t *testing.T) {
	rules, err := rewrite.ParseRewriteRules([]rewrite.RawMitmRule{
		{Url: "/echo", Action: C.MitmRequestJS, Script: `function rewrite(m) { return proxycat.respond({body: m.body}) }`},
	})
	if err != nil {
		t.Fatal(err)
	}
	upstream := tunnelFunc(func(conn net.Conn, _ *C.Metadata) {
		conn.Close()
		t.Error("local reply unexpectedly dialed upstream")
	})
	for i := 0; i < 8; i++ {
		client, server := net.Pipe()
		client.SetDeadline(time.Now().Add(3 * time.Second))
		go mitm.HandleConn(server, &C.Metadata{Host: "widgets.test", DstPort: 80}, upstream, &mitm.Option{Handler: rewrite.NewHandler(rules)})
		_, err := io.WriteString(client, "POST /echo HTTP/1.1\r\nHost: widgets.test\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok")
		if err != nil {
			client.Close()
			t.Fatal(err)
		}
		res, err := http.ReadResponse(bufio.NewReader(client), nil)
		if err != nil {
			client.Close()
			t.Fatal(err)
		}
		body, err := io.ReadAll(res.Body)
		res.Body.Close()
		client.Close()
		if err != nil || string(body) != "ok" {
			t.Fatalf("reply %d: %q, %v", i, body, err)
		}
	}
}
