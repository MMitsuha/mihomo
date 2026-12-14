package rewrite

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	mhttp "github.com/metacubex/http"
)

func TestScriptLocalResponse(t *testing.T) {
	for _, tc := range []struct{ source, body string }{
		{`function rewrite(m) { return proxycat.respond({status:201, headers:{"X-Test":"ok"}, body:m.body+"!"}) }`, "source!"},
		{`function rewrite() { return proxycat.respond({status:201, headers:{"X-Test":["ok"]}}) }`, ""},
		{CompatScript(`$done({response:{status:201,headers:{"X-Test":"ok"},body:$request.body+$argument}})`, "?", "surge", false), "source?"},
		{CompatScript(`$done({status:"HTTP/1.1 201 Created",headers:{"X-Test":"ok"},bodyBytes:new Uint8Array([255,0])})`, "", "qx", false), "\xff\x00"},
	} {
		p, err := compileScript(tc.source)
		if err != nil {
			t.Fatal(err)
		}
		req, _ := mhttp.NewRequest("POST", "https://probe.test/path", strings.NewReader("source"))
		req.Header.Set("Content-Type", "text/plain")
		req.Header.Set("Authorization", "secret")
		req.Header.Set("Content-Length", "6")
		outcome, res, err := rewriteScriptRequestWithReply(req, p, nil)
		req.Body.Close()
		if err != nil || outcome != outcomeApplied || res == nil || res.StatusCode != 201 || res.Header.Get("X-Test") != "ok" || res.Header.Get("Authorization") != "" {
			t.Fatalf("source %s: %q, %#v, %v", tc.source, outcome, res, err)
		}
		got, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || string(got) != tc.body {
			t.Fatalf("body %q, err %v", got, err)
		}
	}
}

func TestScriptLocalResponseRefusals(t *testing.T) {
	for _, options := range []string{`{status:101}`, `{headers:{Bad:"text\r\nextra"}}`, `{body:"x".repeat(1048577)}`} {
		p, err := compileScript(`function rewrite() { return proxycat.respond(` + options + `) }`)
		if err != nil {
			t.Fatal(err)
		}
		req, _ := mhttp.NewRequest("GET", "https://probe.test/", nil)
		outcome, res, err := rewriteScriptRequestWithReply(req, p, nil)
		if err != nil || outcome != outcomeFailed || res != nil {
			t.Errorf("accepted %s", options)
		}
	}
	p, err := compileScript(`function rewrite() { return proxycat.respond({body:"x"}) }`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.run(scriptMessage{Status: 200}); err == nil {
		t.Error("accepted local response after forwarding")
	}
}

func TestCompatRewrite(t *testing.T) {
	source := CompatScript(`
		if (typeof $loon === "undefined" || $request.method !== "GET") throw 0
		$response.headers["X-Mode"] = $argument
		$done({headers:$response.headers, body:JSON.parse($response.body).text, status:201})
	`, "quoted\"\nnext", "loon", false)
	p, err := compileScript(source)
	if err != nil {
		t.Fatal(err)
	}
	input := scriptMessage{URL: "https://probe.test/", Status: 200, Body: `{"text":"changed"}`,
		Headers: map[string][]string{"Set-Cookie": {"a=1", "b=2"}}, Request: &scriptRequest{Method: "GET"}}
	got, err := p.run(input)
	if err != nil || got.Body != "changed" || got.Status != 201 || !reflect.DeepEqual(got.Headers["X-Mode"], []string{"quoted\"\nnext"}) ||
		!reflect.DeepEqual(got.Headers["Set-Cookie"], input.Headers["Set-Cookie"]) {
		t.Fatalf("got %#v, %v", got, err)
	}
}

func TestCompatNetworkPolicy(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Module") != "yes" {
			t.Error("missing header")
		}
		fmt.Fprint(w, "ok")
	}))
	defer server.Close()
	for _, tc := range []struct{ family, source string }{
		{"QX", `(async()=>{try { let r=await $task.fetch(opts); $done(r.body+r.statusCode) } catch { $done("blocked") }})()`},
		{"surge", `$httpClient.get(opts,(err,res,body)=>$done(err?"blocked":body+res.status))`},
	} {
		source := CompatScript(fmt.Sprintf(`const opts={url:%q,headers:{"X-Module":"yes"}}; `, server.URL)+tc.source, "", tc.family, true)
		for _, test := range []struct {
			hosts []string
			want  string
		}{{nil, "blocked"}, {[]string{"127.0.0.1"}, "ok200"}} {
			got, err := RunScriptTask(context.Background(), source, "manual", "", test.hosts)
			if err != nil || got != test.want {
				t.Fatalf("%s %v: %q, %v", tc.family, test.hosts, got, err)
			}
		}
	}
}

func TestCompatBinaryResponse(t *testing.T) {
	for _, tc := range []struct{ family, code string }{
		{"quantumultx", `
			if (!($response.bodyBytes instanceof ArrayBuffer)) throw 0
			const bytes = new Uint8Array($response.bodyBytes)
			bytes[1] = 255
			$done({bodyBytes:bytes.buffer})
		`},
		{"surge", `
			if (!($response.body instanceof Uint8Array)) throw 0
			$response.body[1] = 255
			$done({body:$response.body})
		`},
	} {
		p, err := compileScript(CompatScript(tc.code, "", tc.family, false))
		if err != nil {
			t.Fatal(err)
		}
		p.binary = true
		input := scriptMessage{Status: 200, BodyBytes: []byte{0xfe, 0, 0}}
		got, err := p.run(input)
		if err != nil || !reflect.DeepEqual(got.BodyBytes, []byte{0xfe, 0xff, 0}) || input.BodyBytes[1] != 0 {
			t.Fatalf("%s binary: got %v, err %v", tc.family, got.BodyBytes, err)
		}
	}
}

func TestCompatCompletionSafety(t *testing.T) {
	for _, code := range []string{
		`$done({body:"private"}); throw "private"`,
		`$done({body:"private"}); $done({})`,
		`$done({bodyBytes:new Int16Array(1)})`,
		`Promise.resolve().then(() => { while(true){} })`,
	} {
		p, err := compileScript(CompatScript(code, "", "stash", false))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.run(scriptMessage{Status: 200}); err == nil || strings.Contains(err.Error(), "private") {
			t.Fatalf("unsafe completion for %s: %v", code, err)
		}
	}
}
