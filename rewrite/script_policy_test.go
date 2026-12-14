package rewrite

import (
	"fmt"
	"testing"
)

func TestLoonModuleDNS(t *testing.T) {
	for _, test := range []struct{ options, want string }{
		{`{domain:"127.0.0.1"}`, "A 127.0.0.1"},
		{`{domain:"other.test"}`, "HOST_NOT_ALLOWED"},
		{`{domain:"127.0.0.1",protocol:"udp",server:"untrusted.test"}`, "UNSUPPORTED_PROTOCOL"},
		{`{domain:"127.0.0.1",timeout:0}`, "INVALID_ARGUMENT"},
	} {
		source := CompatScript(fmt.Sprintf(`$dns.query(%s, (error,result)=>{
			$done(error ? error.code : result.answers[0].type + " " + result.answers[0].value)
		})`, test.options), "", "loon", true)
		got, err := RunModuleScriptTask(t.Context(), source, "manual", "", []string{"127.0.0.1"}, testModuleID)
		if err != nil || got != test.want {
			t.Errorf("%s: %q %v", test.options, got, err)
		}
	}
	n := &scriptNetwork{ctx: t.Context(), hosts: []string{"127.0.0.1"}}
	n.requests.Store(8)
	if n.resolveHost("127.0.0.1", "100") != `"TOO_MANY_REQUESTS"` {
		t.Fatal("DNS ignored shared HTTP limit")
	}
}
