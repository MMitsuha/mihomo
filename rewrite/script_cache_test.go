package rewrite

import (
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

func TestSharedScriptCodeDoesNotShareRuntimeState(t *testing.T) {
	cache := make(ScriptCache)
	source := CompatScript(`$done({body:$argument})`, "original", "surge", false)
	var first *scriptProgram
	for _, name := range []string{"first", "second"} {
		r, err := cache.parseRewrite(RawMitmRule{Action: C.MitmResponseJS, Url: "/x", ModuleID: name, Script: source, ScriptArgument: &name, NetworkHosts: []string{name + ".example"}})
		if err != nil {
			t.Fatal(err)
		}
		p := r.(*scriptRule).program
		if first == nil {
			first = p
		} else if p == first || p.code != first.code || p.storageScope == first.storageScope || first.networkHosts[0] != "first.example" {
			t.Fatal("only bytecode should be shared")
		}
		got, err := p.run(scriptMessage{Status: 200, URL: "https://example.org/x", Headers: map[string][]string{}, BodyBytes: []byte("before")})
		if err != nil || string(got.BodyBytes) != name {
			t.Fatalf("got %q: %v", got.BodyBytes, err)
		}
	}
	if len(cache) != 1 {
		t.Fatalf("compiled %d times", len(cache))
	}
}
