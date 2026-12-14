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

func TestRejectDropAndTinyGIF(t *testing.T) {
	rules, err := rewrite.ParseRewriteRules([]rewrite.RawMitmRule{
		{Url: "/block$", Action: C.MitmRejectDrop},
		{Url: "/pixel$", Action: C.MitmRejectTinyGIF},
		{Url: "/missing$", Action: C.MitmRejectNoDrop},
	})
	if err != nil {
		t.Fatal(err)
	}
	open := func() net.Conn {
		client, server := net.Pipe()
		client.SetDeadline(time.Now().Add(3 * time.Second))
		t.Cleanup(func() { client.Close() })
		upstream := tunnelFunc(func(conn net.Conn, _ *C.Metadata) {
			conn.Close()
			t.Error("unexpected upstream call")
		})
		go mitm.HandleConn(server, &C.Metadata{Host: "widgets.test", DstPort: 80}, upstream, &mitm.Option{Handler: rewrite.NewHandler(rules)})
		return client
	}
	client := open()
	if _, err := io.WriteString(client, "GET /block HTTP/1.1\r\nHost: widgets.test\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if n, err := client.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("expected HTTP/1 close without a response; n=%d err=%v", n, err)
	}
	conn, err := (&http.Http2Transport{}).NewClientConn(open())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	req, _ := http.NewRequest("GET", "http://widgets.test/block", nil)
	if reply, err := conn.RoundTrip(req); err == nil {
		reply.Body.Close()
		t.Fatal("HTTP/2 drop produced a response")
	}
	for _, path := range []string{"pixel", "missing"} {
		req, _ := http.NewRequest("GET", "http://widgets.test/"+path, nil)
		reply, err := conn.RoundTrip(req)
		if err != nil {
			t.Fatalf("stream reset affected next HTTP/2 stream: %v", err)
		}
		body, err := io.ReadAll(reply.Body)
		reply.Body.Close()
		if err != nil || path == "pixel" && (reply.StatusCode != 200 || reply.Header.Get("Content-Type") != "image/gif" || len(body) != 43 || string(body[:6]) != "GIF89a") ||
			path == "missing" && reply.StatusCode != 404 {
			t.Errorf("unexpected %s reply: status=%d body=%x err=%v", path, reply.StatusCode, body, err)
		}
	}
}

func TestConditionalFieldPipeline(t *testing.T) {
	pattern := "^v([0-9]+)$"
	rules, err := rewrite.ParseRewriteRules([]rewrite.RawMitmRule{
		{Url: "/route", Method: "POST", Action: C.MitmReject},
		{Url: "/route", RequestHeaders: map[string]string{"X-Missing": ".*"}, Action: C.MitmReject},
		{Url: "/route", Method: "GET", Action: C.MitmRequestHeader, Header: "X-Test", Operation: "set", New: "v1", Continue: true},
		{Url: "/route", Action: C.MitmRequestHeader, Header: "X-Test", Operation: "add", New: "v2", Continue: true},
		{Url: "/route", Action: C.MitmRequestHeader, Header: "X-Test", Operation: "replace-regex", Old: &pattern, New: "tag-$1", Continue: true},
		{Url: "/route", Action: C.MitmRequestHeader, Header: "X-Remove", Operation: "delete", Continue: true},
		{Url: "/route", Action: C.MitmRequestHeader, Header: "X-Absent", Operation: "replace", New: "not-added", Continue: true},
		{Url: "/route", Action: C.MitmResponseHeader, Header: "X-Result", Operation: "set", New: "wrong", ResponseStatus: 404},
		{Url: "/route", Action: C.MitmResponseHeader, Header: "X-Result", Operation: "replace", New: "changed", Continue: true,
			ResponseStatus: 200, RequestHeaders: map[string]string{"X-Test": "tag-2", "Host": "^widgets"}, ResponseHeaders: map[string]string{"X-Result": "^old$"}},
		{Url: "/route", Action: C.MitmResponseBody, ResponseHeaders: map[string]string{"x-result": "^changed$"}, New: "done"},
		{Url: "/route", Action: C.MitmResponseBody, New: "not reached"},
	})
	if err != nil {
		t.Fatal(err)
	}
	upstream := tunnelFunc(func(conn net.Conn, _ *C.Metadata) {
		defer conn.Close()
		request, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			t.Error(err)
			return
		}
		values := request.Header.Values("X-Test")
		if len(values) != 2 || values[0] != "tag-1" || values[1] != "tag-2" || request.Header.Get("X-Remove") != "" || request.Header.Get("X-Absent") != "" {
			t.Errorf("unexpected request headers: %v", request.Header)
		}
		fmt.Fprint(conn, "HTTP/1.1 200 OK\r\nX-Result: old\r\nContent-Type: text/plain\r\nContent-Length: 3\r\nConnection: close\r\n\r\nraw")
	})
	client, server := net.Pipe()
	defer client.Close()
	client.SetDeadline(time.Now().Add(3 * time.Second))
	go mitm.HandleConn(server, &C.Metadata{Host: "widgets.test", DstPort: 80}, upstream, &mitm.Option{Handler: rewrite.NewHandler(rules)})
	if _, err := io.WriteString(client, "GET /route HTTP/1.1\r\nHost: widgets.test\r\nX-Remove: old\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(client), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil || res.Header.Get("X-Result") != "changed" || string(data) != "done" {
		t.Errorf("unexpected transformed response: %v %q: %v", res.Header, data, err)
	}
}
