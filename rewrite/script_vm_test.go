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

func TestScriptBundledSourceSize(t *testing.T) {
	const function = "function rewrite(m){ return m }"
	source := function + strings.Repeat(" ", (256<<10)-len(function))
	if err := ValidateScript(source); err != nil {
		t.Fatalf("expected bundled script to compile: %v", err)
	}
	if err := ValidateScript(source + " "); err == nil {
		t.Fatal("accepted script over the source limit")
	}
}

func TestScriptBinarySubarrayAndRequestContext(t *testing.T) {
	p, err := compileScript(`function rewrite(m) {
		if (m.body !== '\x04\x05\x00\x06' || !(m.bodyBytes instanceof Uint8Array)) throw 0
		if (m.request.method !== 'POST' || m.request.url !== m.url ||
		    m.request.headers['User-Agent'][0] !== 'client') throw 0
		m.request.headers['User-Agent'][0] = 'ignored'
		m.bodyBytes[1] = 255
		m.bodyBytes = m.bodyBytes.subarray(1, 3)
		return m
	}`)
	if err != nil {
		t.Fatal(err)
	}
	input := scriptMessage{URL: "https://example.com/", Status: 200, BodyBytes: []byte{4, 5, 0, 6},
		Request: &scriptRequest{URL: "https://example.com/", Method: "POST", Headers: map[string][]string{"User-Agent": {"client"}}}}
	got, err := p.run(input)
	if err != nil || !reflect.DeepEqual(got.BodyBytes, []byte{255, 0}) {
		t.Fatalf("got bytes %v, error %v", got.BodyBytes, err)
	}
	if input.BodyBytes[1] != 5 || got.Request != input.Request || input.Request.Headers["User-Agent"][0] != "client" {
		t.Fatal("input bytes or request context modified")
	}
}

func TestScriptBinaryBoundsAndKinds(t *testing.T) {
	for _, tc := range []struct {
		name, edit string
		size       int
		valid      bool
	}{
		{"empty bytes", "", 0, true},
		{"one MiB", "", 1 << 20, true},
		{"oversize input", "", 1<<20 + 1, false},
		{"oversize output", "m.bodyBytes = new Uint8Array((1<<20)+1)", 1, false},
		{"wrong view", "m.bodyBytes = new Int8Array(1)", 1, false},
		{"missing bytes", "delete m.bodyBytes", 1, false},
		{"conflicting edits", "m.body = 'text'; m.bodyBytes[0] = 1", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := compileScript("function rewrite(m){" + tc.edit + "; return m}")
			if err != nil {
				t.Fatal(err)
			}
			data := make([]byte, tc.size)
			got, err := p.run(scriptMessage{Status: 200, BodyBytes: data})
			if tc.valid && (err != nil || !reflect.DeepEqual(got.BodyBytes, data)) {
				t.Fatalf("got %d bytes, error %v", len(got.BodyBytes), err)
			}
			if !tc.valid && err == nil {
				t.Fatal("invalid binary message accepted")
			}
		})
	}
}

func TestScriptStorageAvailableAtInitialization(t *testing.T) {
	p, err := compileScript(`const read = storage.getItem; function rewrite(m) {
		m.body = typeof read; return m
	}`)
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.run(scriptMessage{Status: 200})
	if err != nil || got.Body != "function" {
		t.Fatalf("storage function unavailable: got %q, error %v", got.Body, err)
	}
}

func TestTextScriptCustomSerialization(t *testing.T) {
	p, err := compileScript(`function rewrite(m) {
		return {toJSON() { m.body = "updated"; return m }}
	}`)
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.run(scriptMessage{URL: "https://example.com/", Status: 200, Body: "original"})
	if err != nil || got.Body != "updated" {
		t.Fatalf("got %q, error %v", got.Body, err)
	}
}
