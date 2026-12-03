package nat

import (
	"net"
	"strconv"
	"sync"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

type testSender struct{ C.PacketSender }

func makeSender() C.PacketSender { return testSender{} }

func TestConcurrentLocalConnCreation(t *testing.T) {
	table := New()
	table.GetOrCreate("source", makeSender)
	const workers = 16
	var locks [workers]*sync.Cond
	var connections [workers]net.UDPConn
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			key := strconv.Itoa(i)
			if !table.AddForLocalConn("source", key, &connections[i]) {
				t.Errorf("failed to add %s", key)
			}
			locks[i], _ = table.GetOrCreateLockForLocalConn("source", "shared")
		}()
	}
	wg.Wait()
	for i := range workers {
		if locks[i] == nil || locks[i] != locks[0] {
			t.Fatal("expected all callers to share a lock")
		}
		if got := table.GetForLocalConn("source", strconv.Itoa(i)); got != &connections[i] {
			t.Fatalf("lost local connection %d", i)
		}
	}
	visited := 0
	table.RangeForLocalConn("source", func(key string, conn *net.UDPConn) bool {
		visited++
		table.DeleteForLocalConn("source", key)
		return true
	})
	if visited != workers {
		t.Fatalf("visited %d connections, want %d", visited, workers)
	}
	table.DeleteLockForLocalConn("source", "shared")
	if lock, loaded := table.GetOrCreateLockForLocalConn("source", "shared"); loaded || lock == locks[0] {
		t.Fatal("expected a fresh lock after deletion")
	}
}

func BenchmarkNATSenderEntry(b *testing.B) {
	for _, cleanup := range []bool{false, true} {
		name := "CreateDelete"
		if cleanup {
			name = "TunnelTeardown"
		}
		b.Run(name, func(b *testing.B) {
			table := New()
			b.ReportAllocs()
			for b.Loop() {
				table.GetOrCreate("source", makeSender)
				if cleanup {
					table.RangeForLocalConn("source", func(string, *net.UDPConn) bool { return true })
				}
				table.Delete("source")
			}
		})
	}
}
