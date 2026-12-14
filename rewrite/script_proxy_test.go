package rewrite

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

type policyProbe struct {
	C.Proxy
	dials atomic.Int32
}

func (p *policyProbe) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	if _, ok := ctx.Deadline(); ok && metadata.Type == C.INNER && metadata.DstIP.IsLoopback() {
		p.dials.Add(1)
	}
	return nil, errScriptHTTP
}

func TestScriptProxyGrant(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("script with a named policy fell back to direct")
	}))
	defer server.Close()
	probe := new(policyProbe)
	SetScriptProxy(func(moduleID, policy string) C.Proxy {
		if moduleID == testModuleID && policy == "probe" {
			return probe
		}
		return nil
	})
	defer SetScriptProxy(nil)
	for _, tc := range []struct{ family, options, source string }{
		{"qx", `opts:{policy:"probe"}`, `$task.fetch(opts).then(()=>$done("wrong"),()=>$done("failed"))`},
		{"surge", `node:"probe"`, `$httpClient.get(opts,err=>$done(err?"failed":"wrong"))`},
		{"", `policy:"probe"`, `function run(e,done){proxycat.http(opts,err=>done(err?"failed":"wrong"))}`},
	} {
		for _, input := range []struct {
			id    string
			hosts []string
			dials int32
		}{
			{"", []string{"127.0.0.1"}, 0},
			{testModuleID, nil, 0},
			{testModuleID, []string{"127.0.0.1"}, 1},
		} {
			code := fmt.Sprintf(`const opts={url:%q,%s};`, server.URL, tc.options) + tc.source
			if tc.family != "" {
				code = CompatScript(code, "", tc.family, true)
			}
			got, err := RunModuleScriptTask(t.Context(), code, "manual", "", input.hosts, input.id)
			if n := probe.dials.Swap(0); err != nil || got != "failed" || n != input.dials {
				t.Fatalf("%s: got %q, %v, dials=%d", tc.family, got, err, n)
			}
		}
	}
}
