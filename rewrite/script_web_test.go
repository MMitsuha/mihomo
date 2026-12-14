package rewrite

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestScriptBrowserLimitsAndCompletion(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/wait":
			<-r.Context().Done()
		case "/redirect":
			http.Redirect(w, r, "/next", 302)
		case "/next":
			t.Error("manual redirect followed")
		case "/large":
			io.WriteString(w, strings.Repeat("a", scriptNetworkBodyLimit+1))
		default:
			calls.Add(1)
		}
	}))
	defer server.Close()
	for _, tc := range []struct{ code, want string }{
		{`fetch(url+"/wait").catch(()=>{}); setTimeout(()=>$done("early"),25)`, "early"},
		{`fetch(url+"/large").then(()=>$done("wrong"),()=>$done("rejected"))`, "rejected"},
		{`fetch(url+"/redirect",{redirect:"manual"}).then(res=>$done(String(res.status)))`, "302"},
		{`Promise.allSettled(Array.from({length:10},(_,i)=>i%2?fetch(url):$task.fetch(url))).then(a=>$done(String(a.filter(x=>x.status==="fulfilled").length)))`, "8"},
	} {
		code := fmt.Sprintf("const url=%q;", server.URL) + tc.code
		start := time.Now()
		got, err := RunScriptTask(t.Context(), CompatScript(code, "", "qx", true), "manual", "", []string{"127.0.0.1"})
		if err != nil || got != tc.want || time.Since(start) > 2*time.Second {
			t.Errorf("%s: got %q %v", tc.want, got, err)
		}
	}
	if n := calls.Load(); n != 8 {
		t.Fatalf("requests = %d", n)
	}
}

func TestScriptBrowserFormAndGzip(t *testing.T) {
	code := `function run(e, done) {
		const f = new FormData()
		f.append("username","example")
		f.append("sample",new Blob([new Uint8Array([0,255,1])]),"a.bin")
		const req = new Request("https://test.invalid/", {method:"POST", body:f})
		req.formData().then(async form=>{
			const compressed = $utils.gzip(new Uint8Array(await form.get("sample").arrayBuffer()))
			const raw = $utils.ungzip(compressed)
			const r = Response.json({field:form.get("username")})
			done([raw.join("-"),(await r.clone().json()).field,r.headers.get("content-type"),r.bodyUsed].join("/"))
		})
	}`
	got, err := RunScriptTask(t.Context(), code, "manual", "", nil)
	if err != nil || got != "0-255-1/example/application/json/false" {
		t.Fatalf("web helpers: %q, %v", got, err)
	}
}

func TestScriptBrowserFetch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-ProxyCat-Script-Options") != "" {
			t.Error("internal field leaked")
		}
		b, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || string(b) != "\x00\xff\x01" {
			t.Errorf("request: %s %x", r.Method, b)
		}
		w.Header().Set("X-Echo", "ok")
		w.WriteHeader(201)
		w.Write(b)
	}))
	defer server.Close()
	for name, code := range map[string]string{
		"browser": `fetch(url,{method:"POST",body:bytes}).then(async res=>$done([res.status,res.headers.get("x-echo"),new Uint8Array(await res.arrayBuffer())].join("/")))`,
		"qx":      `$task.fetch({url,method:"POST",bodyBytes:bytes.buffer}).then(res=>$done([res.statusCode,res.headers["X-Echo"],new Uint8Array(res.bodyBytes)].join("/")))`,
		"surge":   `$httpClient.post({url,body:bytes,"binary-mode":true},(err,res,b)=>$done([res.status,res.headers["X-Echo"],b].join("/")))`,
	} {
		body := fmt.Sprintf(`const url=%q,bytes=new Uint8Array([0,255,1]);`, server.URL) + code
		got, err := RunScriptTask(t.Context(), CompatScript(body, "", name, true), "manual", "", []string{"127.0.0.1"})
		if err != nil || got != "201/ok/0,255,1" {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
}

func TestScriptBrowserIsolation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/set" {
			http.SetCookie(w, &http.Cookie{Name: "demo", Value: "yes"})
		}
		fmt.Fprint(w, r.Header.Get("Cookie"))
	}))
	defer server.Close()
	code := fmt.Sprintf(`const url=%q;
		(async()=>{
			const before = await (await fetch(url+"/set")).text()
			const current = await (await fetch(url)).text()
			const omitted = await (await fetch(url,{credentials:"omit"})).text()
			$done([before,current,omitted].join("/"))
		})()`, server.URL)
	for i := 0; i < 2; i++ {
		got, err := RunScriptTask(t.Context(), CompatScript(code, "", "surge", true), "manual", "", []string{"127.0.0.1"})
		if err != nil || got != "/demo=yes/" {
			t.Fatalf("cookies: %q, %v", got, err)
		}
	}
}

func TestScriptBrowserAbortAndHostChecks(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "http://localhost"+strings.TrimPrefix(r.Host, "127.0.0.1")+"/forbidden", 302)
		case "/wait":
			<-r.Context().Done()
		default:
			t.Error("forbidden destination was contacted")
		}
	}))
	defer server.Close()
	for _, path := range []string{"/wait", "/redirect", "/forbidden"} {
		hosts := []string{"127.0.0.1"}
		if path == "/forbidden" {
			hosts = nil
		}
		code := fmt.Sprintf(`const c=new AbortController()
			if(%q==="/wait") setTimeout(()=>c.abort(),40)
			fetch(%q,{signal:c.signal}).then(()=>$done("allowed"),()=>$done("blocked"))`, path, server.URL+path)
		started := time.Now()
		got, err := RunScriptTask(t.Context(), CompatScript(code, "", "surge", true), "manual", "", hosts)
		if err != nil || got != "blocked" || time.Since(started) > time.Second*2 {
			t.Errorf("%s: %q, %v", path, got, err)
		}
	}
}
