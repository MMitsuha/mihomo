package resource

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/constant/features"
	P "github.com/metacubex/mihomo/constant/provider"
)

type stubHTTPVehicle struct {
	path   string
	readFn func(ctx context.Context, oldHash utils.HashType) ([]byte, utils.HashType, error)
}

func (v *stubHTTPVehicle) Read(ctx context.Context, oldHash utils.HashType) ([]byte, utils.HashType, error) {
	return v.readFn(ctx, oldHash)
}

func (v *stubHTTPVehicle) Write(buf []byte) error {
	if err := os.MkdirAll(filepath.Dir(v.path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(v.path, buf, 0o600)
}

func (v *stubHTTPVehicle) Path() string        { return v.path }
func (v *stubHTTPVehicle) Url() string         { return "http://example.invalid/item" }
func (v *stubHTTPVehicle) Proxy() string       { return "" }
func (v *stubHTTPVehicle) Type() P.VehicleType { return P.HTTP }

func TestFetcherInitialLocalUsesCacheWithoutNetwork(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cached.txt")
	if err := os.WriteFile(path, []byte("cached-body"), 0o600); err != nil {
		t.Fatal(err)
	}
	var reads atomic.Int32
	v := &stubHTTPVehicle{
		path: path,
		readFn: func(ctx context.Context, oldHash utils.HashType) ([]byte, utils.HashType, error) {
			reads.Add(1)
			return []byte("remote"), utils.MakeHash([]byte("remote")), nil
		},
	}
	f := NewFetcher("cached", time.Hour, v, nil, func(b []byte) (string, error) {
		return string(b), nil
	}, nil)
	defer f.Close()

	got, loaded, err := f.InitialLocal()
	if err != nil || !loaded || got != "cached-body" {
		t.Fatalf("InitialLocal = (%q, %t, %v), want (cached-body, true, nil)", got, loaded, err)
	}
	if reads.Load() != 0 {
		t.Fatalf("cached InitialLocal invoked Read %d times", reads.Load())
	}
}

func TestFetcherInitialLocalDefersUncachedHTTPAndRetriesOnFailure(t *testing.T) {
	for _, tc := range []struct {
		name     string
		interval time.Duration
	}{
		{"periodic interval", 40 * time.Millisecond},
		{"zero interval retry", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "remote.txt")
			var reads atomic.Int32
			v := &stubHTTPVehicle{
				path: path,
				readFn: func(ctx context.Context, oldHash utils.HashType) ([]byte, utils.HashType, error) {
					if reads.Add(1) == 1 {
						return nil, utils.HashType{}, errors.New("transient failure")
					}
					data := []byte("recovered")
					return data, utils.MakeHash(data), nil
				},
			}
			updated := make(chan string, 2)
			f := NewFetcher("uncached", tc.interval, v, nil, func(b []byte) (string, error) {
				return string(b), nil
			}, func(val string) {
				updated <- val
			})
			if tc.interval == 0 {
				f.backoff.Min = 20 * time.Millisecond
				f.backoff.Max = 40 * time.Millisecond
			}
			defer f.Close()

			_, loaded, err := f.InitialLocal()
			if err != nil || loaded {
				t.Fatalf("InitialLocal = (loaded=%t, err=%v), want (false, nil)", loaded, err)
			}
			if reads.Load() != 0 {
				t.Fatalf("InitialLocal unexpectedly hit network (%d reads)", reads.Load())
			}

			if _, err := f.InitialRemote(); err == nil {
				t.Fatal("expected first InitialRemote attempt to fail")
			}

			select {
			case got := <-updated:
				if got != "recovered" {
					t.Fatalf("retry updated value = %q, want recovered", got)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("retry loop did not recover after initial failure")
			}
		})
	}
}

func TestFetcherCloseCancelsInFlightRemote(t *testing.T) {
	started := make(chan struct{})
	cancelled := make(chan struct{})
	var onUpdateCalled atomic.Bool
	v := &stubHTTPVehicle{
		path: filepath.Join(t.TempDir(), "cancel.txt"),
		readFn: func(ctx context.Context, oldHash utils.HashType) ([]byte, utils.HashType, error) {
			close(started)
			<-ctx.Done()
			close(cancelled)
			return nil, utils.HashType{}, ctx.Err()
		},
	}
	f := NewFetcher("cancel", time.Hour, v, nil, func(b []byte) (string, error) {
		return string(b), nil
	}, func(string) {
		onUpdateCalled.Store(true)
	})

	done := make(chan error, 1)
	go func() {
		_, err := f.InitialRemote()
		done <- err
	}()

	<-started
	_ = f.Close()

	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("Close did not cancel in-flight Read context")
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("InitialRemote err = %v, want context.Canceled", err)
	}
	if onUpdateCalled.Load() {
		t.Fatal("onUpdate ran after Close")
	}
}

func TestFetcherLowMemorySerializesParse(t *testing.T) {
	var active atomic.Int32
	var maxActive atomic.Int32
	var wg sync.WaitGroup
	dir := t.TempDir()

	for i := range 4 {
		i := i
		v := &stubHTTPVehicle{
			path: filepath.Join(dir, string(rune('a'+i))+".txt"),
			readFn: func(ctx context.Context, oldHash utils.HashType) ([]byte, utils.HashType, error) {
				b := []byte("payload")
				return b, utils.MakeHash(b), nil
			},
		}
		f := NewFetcher("p", 0, v, nil, func(b []byte) (string, error) {
			cur := active.Add(1)
			for {
				prev := maxActive.Load()
				if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
			active.Add(-1)
			return string(b), nil
		}, nil)
		defer f.Close()

		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := f.Update()
			if err != nil {
				t.Errorf("Update: %v", err)
			}
		}()
	}
	wg.Wait()

	if features.WithLowMemory && maxActive.Load() > 1 {
		t.Fatalf("under with_low_memory max concurrent parses = %d, want 1", maxActive.Load())
	}
}
