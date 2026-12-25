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
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/constant/features"

	"github.com/stretchr/testify/require"
)

func TestHealthCheckDelaysInitialRoundAndCancelsOnClose(t *testing.T) {
	prevDelay := initialCheckDelay
	initialCheckDelay = 120 * time.Millisecond
	t.Cleanup(func() { initialCheckDelay = prevDelay })

	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	proxy := adapter.NewProxy(outbound.NewDirect())
	p := baseProvider{healthCheck: NewHealthCheck([]C.Proxy{proxy}, server.URL, 5000, 3600, true, nil)}
	require.NoError(t, p.Initial())

	// Must not fire synchronously mid-ApplyConfig before the startup delay elapses.
	require.Never(t, func() bool { return requests.Load() > 0 }, 60*time.Millisecond, 5*time.Millisecond)
	require.NoError(t, p.Close())

	// After Close(), the cancelled startup timer must never launch a probe.
	require.Never(t, func() bool { return requests.Load() > 0 }, 150*time.Millisecond, 5*time.Millisecond)
}

func TestHealthCheckDeduplicatesSharedProxyAcrossGroups(t *testing.T) {
	var requests atomic.Int32
	gate := make(chan struct{})
	firstEntered := make(chan struct{})
	var enterOnce sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		enterOnce.Do(func() { close(firstEntered) })
		<-gate
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	shared := adapter.NewProxy(outbound.NewDirect())
	hc1 := NewHealthCheck([]C.Proxy{shared}, server.URL, 5000, 3600, false, nil)
	hc2 := NewHealthCheck([]C.Proxy{shared}, server.URL, 5000, 3600, false, nil)
	defer hc1.close()
	defer hc2.close()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		hc1.check(true)
	}()

	<-firstEntered
	// While hc1's probe is in flight, hc2's background check must skip the same proxy+URL.
	hc2.check(true)
	close(gate)
	wg.Wait()

	// Sequential background check within the 10s dedup window must also skip.
	hc2.singleDo.Reset()
	hc2.check(true)
	require.EqualValues(t, 1, requests.Load())

	// Manual check(false) must remain unaffected by background dedup.
	hc2.singleDo.Reset()
	hc2.check(false)
	require.EqualValues(t, 2, requests.Load())
}

func TestHealthCheckGlobalConcurrencyCapUnderLowMemory(t *testing.T) {
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	var total atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
		inFlight.Add(-1)
		total.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	const numGroups = 4
	const proxiesPerGroup = 5
	groups := make([]*HealthCheck, numGroups)
	for i := range numGroups {
		proxies := make([]C.Proxy, proxiesPerGroup)
		for j := range proxiesPerGroup {
			proxies[j] = adapter.NewProxy(outbound.NewDirect())
		}
		groups[i] = NewHealthCheck(proxies, server.URL, 5000, 3600, false, nil)
		defer groups[i].close()
	}

	var wg sync.WaitGroup
	for _, hc := range groups {
		hc := hc
		wg.Add(1)
		go func() {
			defer wg.Done()
			hc.check(true)
		}()
	}
	wg.Wait()

	require.EqualValues(t, numGroups*proxiesPerGroup, total.Load())
	if features.WithLowMemory {
		require.LessOrEqual(t, maxInFlight.Load(), int32(lowMemoryCheckConcurrency))
	}
}
