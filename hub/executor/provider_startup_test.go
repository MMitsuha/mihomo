package executor

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/component/profile/cachefile"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel"
)

func setupExecutorTestHome(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	prev := C.Path.HomeDir()
	C.SetHomeDir(dir)
	t.Cleanup(func() {
		Shutdown()
		C.SetHomeDir(prev)
	})
	return dir
}

func TestApplyConfigDefersUncachedHTTPRuleProviders(t *testing.T) {
	dir := setupExecutorTestHome(t)

	cachedPath := filepath.Join(dir, "rules", "cached.yaml")
	if err := os.MkdirAll(filepath.Dir(cachedPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cachedPath, []byte("payload:\n  - cached.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	reqStarted := make(chan struct{})
	release := make(chan struct{})
	var reqOnce sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqOnce.Do(func() { close(reqStarted) })
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		fmt.Fprint(w, "payload:\n  - deferred.example\n")
	}))
	defer server.Close()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()

	raw := fmt.Sprintf(`
rule-providers:
  cached:
    type: http
    behavior: domain
    url: "%[1]s/cached"
    path: ./rules/cached.yaml
    interval: 3600
  deferred:
    type: http
    behavior: domain
    url: "%[1]s/deferred"
    path: ./rules/deferred.yaml
    interval: 3600
rules:
  - RULE-SET,cached,DIRECT
  - RULE-SET,deferred,REJECT
  - MATCH,DIRECT
`, server.URL)

	cfg, err := ParseWithBytes([]byte(raw))
	if err != nil {
		t.Fatalf("ParseWithBytes: %v", err)
	}
	cfg.Controller.ExternalUI = ""
	cfg.Controller.ExternalUIURL = ""

	start := time.Now()
	ApplyConfig(cfg, true)
	elapsed := time.Since(start)

	if elapsed > time.Second {
		t.Fatalf("ApplyConfig blocked for %v waiting on uncached HTTP rule provider", elapsed)
	}
	if tunnel.Status() != tunnel.Running {
		t.Fatalf("tunnel status = %v, want Running", tunnel.Status())
	}
	// Cached rule provider must already be active synchronously.
	if matched, _ := tunnel.Rules()[0].Match(&C.Metadata{Host: "cached.example"}, C.RuleMatchHelper{}); !matched {
		t.Fatal("cached rule provider was not loaded synchronously")
	}

	select {
	case <-reqStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("deferred rule provider did not start downloading after tunnel.OnRunning()")
	}

	// Hammer Match() concurrently while the deferred rule provider completes.
	stopMatch := make(chan struct{})
	var matchWG sync.WaitGroup
	for range 4 {
		matchWG.Add(1)
		go func() {
			defer matchWG.Done()
			for {
				select {
				case <-stopMatch:
					return
				default:
					_, _ = tunnel.Rules()[1].Match(&C.Metadata{Host: "deferred.example"}, C.RuleMatchHelper{})
				}
			}
		}()
	}

	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if matched, _ := tunnel.Rules()[1].Match(&C.Metadata{Host: "deferred.example"}, C.RuleMatchHelper{}); matched {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(stopMatch)
	matchWG.Wait()

	if matched, _ := tunnel.Rules()[1].Match(&C.Metadata{Host: "deferred.example"}, C.RuleMatchHelper{}); !matched {
		t.Fatal("deferred rule provider did not apply rules after background download completed")
	}
}

func TestApplyConfigProxyProviderWaitBudgetAndLatePatchSelectGroup(t *testing.T) {
	setupExecutorTestHome(t)

	prevBudget := proxyStartupWaitBudget
	proxyStartupWaitBudget = 120 * time.Millisecond
	t.Cleanup(func() { proxyStartupWaitBudget = prevBudget })

	cachefile.Cache().SetSelected("Pick", "late-node")

	reqStarted := make(chan struct{})
	release := make(chan struct{})
	var reqOnce sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqOnce.Do(func() { close(reqStarted) })
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		fmt.Fprint(w, "proxies:\n  - {name: first-node, type: direct}\n  - {name: late-node, type: direct}\n")
	}))
	defer server.Close()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()

	raw := fmt.Sprintf(`
profile:
  store-selected: true
proxy-providers:
  slow:
    type: http
    url: "%s/proxies"
    path: ./proxies/slow.yaml
    interval: 3600
proxy-groups:
  - name: Pick
    type: select
    use: [slow]
rules:
  - MATCH,Pick
`, server.URL)

	cfg, err := ParseWithBytes([]byte(raw))
	if err != nil {
		t.Fatalf("ParseWithBytes: %v", err)
	}
	cfg.Controller.ExternalUI = ""
	cfg.Controller.ExternalUIURL = ""

	start := time.Now()
	ApplyConfig(cfg, true)
	elapsed := time.Since(start)

	if elapsed > time.Second {
		t.Fatalf("ApplyConfig exceeded wait budget: took %v", elapsed)
	}
	select {
	case <-reqStarted:
	case <-time.After(time.Second):
		t.Fatal("uncached proxy provider did not start fetching")
	}

	close(release)
	selector := tunnel.Proxies()["Pick"].Adapter().(*outboundgroup.Selector)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if selector.Now() == "late-node" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := selector.Now(); got != "late-node" {
		t.Fatalf("Pick.Now() = %q after late proxy provider completion, want late-node", got)
	}
}

func TestReloadAndShutdownCancelDeferredProviderDownloads(t *testing.T) {
	for _, action := range []string{"shutdown", "reload"} {
		t.Run(action, func(t *testing.T) {
			setupExecutorTestHome(t)

			reqStarted := make(chan struct{})
			reqCancelled := make(chan struct{})
			var startedOnce, cancelOnce sync.Once
			var hits atomic.Int32

			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				startedOnce.Do(func() { close(reqStarted) })
				<-r.Context().Done()
				cancelOnce.Do(func() { close(reqCancelled) })
			}))
			defer server.Close()

			raw := fmt.Sprintf(`
rule-providers:
  slow:
    type: http
    behavior: domain
    url: "%s/slow"
    path: ./rules/slow.yaml
    interval: 3600
rules:
  - RULE-SET,slow,REJECT
  - MATCH,DIRECT
`, server.URL)

			cfg, err := ParseWithBytes([]byte(raw))
			if err != nil {
				t.Fatalf("ParseWithBytes: %v", err)
			}
			cfg.Controller.ExternalUI = ""
			cfg.Controller.ExternalUIURL = ""
			ApplyConfig(cfg, true)

			select {
			case <-reqStarted:
			case <-time.After(2 * time.Second):
				t.Fatal("deferred rule provider request did not start")
			}

			if action == "shutdown" {
				Shutdown()
			} else {
				nextCfg, err := ParseWithBytes([]byte("rules: ['MATCH,DIRECT']\n"))
				if err != nil {
					t.Fatalf("ParseWithBytes next: %v", err)
				}
				nextCfg.Controller.ExternalUI = ""
				nextCfg.Controller.ExternalUIURL = ""
				ApplyConfig(nextCfg, true)
			}

			select {
			case <-reqCancelled:
			case <-time.After(2 * time.Second):
				t.Fatalf("%s did not cancel in-flight deferred rule provider download", action)
			}
			if hits.Load() != 1 {
				t.Fatalf("unexpected retry count after %s: %d", action, hits.Load())
			}
		})
	}
}
