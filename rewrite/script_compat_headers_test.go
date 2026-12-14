package rewrite

import "testing"

func TestCompatHeadersSupportOwnPropertyLookup(t *testing.T) {
	code := CompatScript(`if ($response.headers.hasOwnProperty("Location")) {
        $response.headers.Location="https://example.test/ok"
    }
    $done({headers:$response.headers})`, "", "Surge", false)
	p, err := compileScript(code)
	if err != nil {
		t.Fatal(err)
	}
	out, err := p.run(scriptMessage{URL: "https://example.test/open", Status: 302, Headers: map[string][]string{"Location": {"https://example.test/old"}}, BodyBytes: []byte("{}")})
	if err != nil || len(out.Headers["Location"]) != 1 || out.Headers["Location"][0] != "https://example.test/ok" {
		t.Fatalf("headers: %+v %v", out.Headers, err)
	}
}
