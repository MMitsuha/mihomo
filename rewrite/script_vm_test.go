package rewrite

import (
	"reflect"
	"strings"
	"testing"
)

func TestScriptIsolatedMessage(t *testing.T) {
	p, err := compileScript(`
	let calls = 0
	function rewrite(m) {
		if ("method" in m || typeof fetch !== "undefined" || typeof require !== "undefined") throw 0
		calls++
		m.body = JSON.stringify({theme: JSON.parse(m.body).theme, calls})
		m.headers["Set-Cookie"].push("b=猫")
		return m
	}`)
	if err != nil {
		t.Fatal(err)
	}
	input := scriptMessage{URL: "http://localhost/", Status: 200, Body: `{"theme":"dark"}`, Headers: map[string][]string{"Set-Cookie": {"a=1"}}}
	for i := 0; i < 2; i++ {
		got, err := p.run(input)
		if err != nil || got.Body != `{"theme":"dark","calls":1}` || !reflect.DeepEqual(got.Headers["Set-Cookie"], []string{"a=1", "b=猫"}) {
			t.Fatalf("output = %+v, error = %v", got, err)
		}
	}
	if len(input.Headers["Set-Cookie"]) != 1 {
		t.Fatal("input mutated")
	}
}

func TestScriptProgramRunsConcurrently(t *testing.T) {
	program, err := compileScript("let calls = 0; function rewrite(m) { m.body = String(++calls); return m }")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"one", "two", "three", "four"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			got, err := program.run(scriptMessage{Method: "GET", URL: "http://localhost/"})
			if err != nil || got.Body != "1" {
				t.Fatalf("body = %q, err = %v", got.Body, err)
			}
		})
	}
}

func TestScriptRejectsInvalidResults(t *testing.T) {
	for _, body := range []string{
		"throw m.body", "while(true){}", "m.body = 'x'.repeat(256<<20); return m",
		"return null", "return {}", "return Promise.resolve(m)",
		"m.headers.Bad = [null]; return m", "m.headers.Bad = 'one'; return m",
		"delete m.body; return m", "m.method = null; return m",
		"Object.defineProperty(m, 'body', {get(){while(true){}}});return m",
	} {
		t.Run(body, func(t *testing.T) {
			p, err := compileScript("function rewrite(m){" + body + "}")
			if err != nil {
				t.Fatal(err)
			}
			_, err = p.run(scriptMessage{Method: "GET", URL: "http://localhost/", Headers: map[string][]string{}, Body: "sensitive payload"})
			if err == nil || strings.Contains(err.Error(), "sensitive payload") {
				t.Fatalf("expected controlled failure, got %v", err)
			}
		})
	}
}

func TestScriptSyntaxAndInputBound(t *testing.T) {
	for _, source := range []string{"  ", "function rewrite(", strings.Repeat(" ", 1<<20)} {
		if err := ValidateScript(source); err == nil {
			t.Fatal("invalid script accepted")
		}
	}
}
