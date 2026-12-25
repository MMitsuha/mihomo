package provider

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

type mockRuleVehicle struct {
	path    string
	reads   atomic.Int32
	payload atomic.Pointer[[]byte]
}

func (v *mockRuleVehicle) Read(ctx context.Context, oldHash utils.HashType) ([]byte, utils.HashType, error) {
	v.reads.Add(1)
	p := v.payload.Load()
	if p == nil {
		return nil, utils.HashType{}, os.ErrNotExist
	}
	buf := append([]byte(nil), (*p)...)
	return buf, utils.MakeHash(buf), nil
}

func (v *mockRuleVehicle) Write(buf []byte) error {
	if err := os.MkdirAll(filepath.Dir(v.path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(v.path, buf, 0o600)
}

func (v *mockRuleVehicle) Path() string          { return v.path }
func (v *mockRuleVehicle) Url() string           { return "http://example.invalid/rules" }
func (v *mockRuleVehicle) Proxy() string         { return "" }
func (v *mockRuleVehicle) Type() P.VehicleType   { return P.HTTP }

func TestRuleSetProviderStrategyConcurrentMatchAndUpdate(t *testing.T) {
	v := &mockRuleVehicle{path: filepath.Join(t.TempDir(), "rules.yaml")}
	first := []byte("payload:\n  - initial.example\n")
	v.payload.Store(&first)

	rp := NewRuleSetProvider("race-test", P.Domain, P.YamlRule, 0, v, nil, nil, nil).(*RuleSetProvider)
	defer rp.Close()

	// Uncached HTTP rule-provider must defer remote fetch from InitialLocal.
	loaded, err := rp.InitialLocal()
	if err != nil {
		t.Fatalf("InitialLocal: %v", err)
	}
	if loaded {
		t.Fatal("InitialLocal unexpectedly reported loaded for uncached HTTP provider")
	}
	if v.reads.Load() != 0 {
		t.Fatalf("InitialLocal triggered %d remote reads, want 0", v.reads.Load())
	}

	stop := make(chan struct{})
	var readers sync.WaitGroup
	for range 8 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			meta := &C.Metadata{Host: "iter-19.example"}
			for {
				select {
				case <-stop:
					return
				default:
				}
				_ = rp.Match(meta, C.RuleMatchHelper{})
				_ = rp.Count()
				_ = rp.Strategy()
				_, _ = rp.MarshalJSON()
			}
		}()
	}

	if err := rp.InitialRemote(); err != nil {
		close(stop)
		readers.Wait()
		t.Fatalf("InitialRemote: %v", err)
	}
	for i := range 40 {
		data := []byte(fmt.Sprintf("payload:\n  - iter-%d.example\n  - shared.example\n", i))
		v.payload.Store(&data)
		if err := rp.Update(); err != nil {
			close(stop)
			readers.Wait()
			t.Fatalf("Update %d: %v", i, err)
		}
	}

	close(stop)
	readers.Wait()

	if !rp.Match(&C.Metadata{Host: "iter-39.example"}, C.RuleMatchHelper{}) {
		t.Fatal("final updated rule did not match")
	}
	if rp.Count() != 2 {
		t.Fatalf("Count = %d, want 2", rp.Count())
	}
}
