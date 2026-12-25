package provider

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/memorypressure"
	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

func TestMemoryPressureDefersScheduledChecks(t *testing.T) {
	memorypressure.SetLevel(1)
	defer memorypressure.SetLevel(0)

	proxy := adapter.NewProxy(outbound.NewReject())
	hc := NewHealthCheck([]C.Proxy{proxy}, "http://example.invalid", 100, 1, false, nil)
	hc.interval = 5 * time.Millisecond
	done := make(chan struct{})
	go func() {
		defer close(done)
		hc.process()
	}()
	defer func() {
		hc.close()
		<-done
	}()

	tested := func() bool { return len(proxy.DelayHistory()) > 0 }
	require.Never(t, tested, 50*time.Millisecond, time.Millisecond)
	memorypressure.SetLevel(0)
	require.Eventually(t, tested, time.Second, time.Millisecond)
}

func TestMemoryPressureAllowsManualCheckAfterProviderUpdate(t *testing.T) {
	memorypressure.SetLevel(2)
	defer memorypressure.SetLevel(0)

	proxy := adapter.NewProxy(outbound.NewReject())
	p := baseProvider{healthCheck: NewHealthCheck(nil, "http://example.invalid", 100, 60, true, nil)}
	defer p.Close()
	p.setProxies([]C.Proxy{proxy})
	require.Never(t, func() bool { return len(proxy.DelayHistory()) > 0 }, 50*time.Millisecond, time.Millisecond)

	p.HealthCheck()
	require.Len(t, proxy.DelayHistory(), 1)
}

func TestManualCheckCompletesWhenPressureInterruptsBackgroundRound(t *testing.T) {
	defer memorypressure.SetLevel(0)
	var requests atomic.Int32
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		<-release
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	defer unblock()

	proxies := make([]C.Proxy, 24)
	for i := range proxies {
		proxies[i] = adapter.NewProxy(outbound.NewDirect())
	}
	inFlightLimit := backgroundCheckConcurrency()
	p := baseProvider{healthCheck: NewHealthCheck(proxies, server.URL, 5000, 3600, false, nil)}
	defer p.Close()
	require.NoError(t, p.Initial())
	require.Eventually(t, func() bool { return requests.Load() == int32(inFlightLimit) }, 3*time.Second, time.Millisecond)
	memorypressure.SetLevel(1)

	manualDone := make(chan struct{})
	go func() {
		p.HealthCheck()
		close(manualDone)
	}()
	unblock()
	select {
	case <-manualDone:
	case <-time.After(5 * time.Second):
		t.Fatal("manual check did not finish")
	}
	// The first wave of background probes finishes. The manual round covers all 24.
	require.EqualValues(t, inFlightLimit+len(proxies), requests.Load())
}
