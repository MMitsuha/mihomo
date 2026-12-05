package rewrite

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	mhttp "github.com/metacubex/http"
	C "github.com/metacubex/mihomo/constant"
)

func TestTaskHTTPCallback(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || r.Header.Get("X-Test") != "yes" || string(body) != "hello" {
			t.Error("request options lost")
		}
		w.WriteHeader(201)
		io.WriteString(w, "ok")
	}))
	defer server.Close()
	source := fmt.Sprintf(`function run(event, done) {
		let ready = false
		proxycat.http({url:%q, method:"POST", headers:{"X-Test":["yes"]},body:event.input},
			(err, res) => { if(err) throw err; done([ready,event.trigger,res.status,res.body].join("/")) })
		ready = true
	}`, server.URL)
	got, err := RunScriptTask(context.Background(), source, "manual", "hello", []string{"127.0.0.1"})
	if err != nil || got != "true/manual/201/ok" {
		t.Fatalf("callback returned %q %v", got, err)
	}
}

func TestScriptNetworkPolicy(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("contacted redirect host")
	}))
	defer other.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://localhost"+other.URL[len("http://127.0.0.1"):], 302)
	}))
	defer redirect.Close()

	for _, hosts := range [][]string{nil, {"127.0.0.1"}} {
		source := fmt.Sprintf(`function run(e, done) { proxycat.http({url:%q}, (err, res) => done(err && !res ? "blocked" : "wrong")) }`, redirect.URL)
		got, err := RunScriptTask(context.Background(), source, "cron", "", hosts)
		if err != nil || got != "blocked" {
			t.Fatalf("got %q, %v", got, err)
		}
	}
	for _, host := range []string{"*.example.org", "user@example.org", "https://example.org/", "host:443", "-foo"} {
		if ValidateScriptNetworkHosts([]string{host}) == nil {
			t.Fatalf("accepted %q", host)
		}
	}
}

func TestScriptCompletion(t *testing.T) {
	for _, body := range []string{"done('a'); done('b')", "done('a'); return 'b'", "return 123"} {
		if _, err := RunScriptTask(context.Background(), "function run(e,done){"+body+"}", "manual", "", nil); err == nil {
			t.Fatalf("accepted invalid completion %s", body)
		}
	}
	p, err := compileScript("function rewrite(m, done) { m.body = 'changed'; done(m) }")
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.run(scriptMessage{Method: "GET"})
	if err != nil || got.Body != "changed" {
		t.Fatalf("rewrite callback: %q, %v", got.Body, err)
	}
}

func TestNetworkTaskCancellation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	source := fmt.Sprintf(`function run(e, done) {proxycat.http({url:%q}, () => done("late"))}`, server.URL)
	if _, err := RunScriptTask(ctx, source, "manual", "", []string{"127.0.0.1"}); err == nil {
		t.Fatal("cancelled invocation returned success")
	}
}

func TestRuleCallbackChain(t *testing.T) {
	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("outbound script request inherited intercepted headers")
		}
		calls++
		fmt.Fprint(w, calls)
	}))
	defer server.Close()
	source := fmt.Sprintf(`function rewrite(message, done) {
		proxycat.http({url:%q}, (err, first) => {
			if (err) throw err
			proxycat.http({url:%q}, (err, second) => {
				if (err) throw err
				message.body = first.body + second.body
				done(message)
			})
		})
	}`, server.URL, server.URL)
	rule, err := ParseRewrite(RawMitmRule{Url: ".*", Action: C.MitmRequestJS, Script: source, NetworkHosts: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := mhttp.NewRequest("GET", "https://example.org", nil)
	req.Header.Set("Authorization", "private")
	req.Header.Set("Cookie", "session=private")
	outcome, err := rewriteScriptRequest(req, rule.(*scriptRule).program, nil)
	if err != nil || outcome != outcomeApplied {
		t.Fatalf("outcome %s, err %v", outcome, err)
	}
	body, _ := io.ReadAll(req.Body)
	if string(body) != "12" {
		t.Fatalf("body %q", body)
	}
}
