package rewrite

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	quickjs "github.com/go-quickjs/go-quickjs"
	"github.com/metacubex/bbolt"
	"github.com/metacubex/mihomo/component/profile/cachefile"
)

func TestScriptStorageDeadlineWhileWriterIsBusy(t *testing.T) {
	db := openStorageTestDB(t, filepath.Join(t.TempDir(), "cache.db"))
	defer db.Close()
	locked, err := db.Begin(true)
	if err != nil {
		t.Fatal(err)
	}
	release := sync.OnceFunc(func() { _ = locked.Rollback() })
	defer release()

	vm := quickjs.New()
	defer vm.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	entered := make(chan struct{})
	s := scriptStorage{ctx: ctx, scope: []byte("busy"), database: func() cachefile.Database {
		close(entered)
		return db
	}}
	if err := s.install(vm); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := vm.EvalContext(ctx, "storage.setItem('key', 'late')")
		done <- err
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("script exited before trying to open storage: %v", err)
	}
	<-ctx.Done()
	select {
	case err := <-done:
		if err == nil {
			t.Error("busy write succeeded after its deadline")
		}
	case <-time.After(250 * time.Millisecond):
		release()
		<-done
		t.Fatal("storage did not return until the writer lock was released")
	}
	release()
	// Wait for the expired transaction to acquire the lock and roll back
	// before checking the persisted state.
	for range cap(scriptStorageWorkers) {
		scriptStorageWorkers <- struct{}{}
		defer func() { <-scriptStorageWorkers }()
	}
	if err := db.Update(func(tx *bbolt.Tx) error {
		if b := tx.Bucket(s.scope); b != nil && b.Get([]byte("key")) != nil {
			t.Error("expired write changed storage")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestScriptStorageLimitsBlockedCacheOpeners(t *testing.T) {
	opened := make(chan struct{}, scriptSlotCount+1)
	unblock := make(chan struct{})
	defer close(unblock)
	open := func() cachefile.Database {
		opened <- struct{}{}
		<-unblock
		return nil
	}
	// Even after the script returns, its cache open may still be outstanding.
	for range scriptSlotCount {
		ctx, cancel := context.WithCancel(t.Context())
		s := scriptStorage{ctx: ctx, database: open}
		done := make(chan error, 1)
		go func() {
			err := s.transact(false, func(*bbolt.Tx) error { return nil })
			done <- err
		}()
		<-opened
		cancel()
		if err := <-done; err != context.Canceled {
			t.Fatalf("canceled cache open returned %v", err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
	defer cancel()
	s := scriptStorage{ctx: ctx, database: open}
	if err := s.transact(false, func(*bbolt.Tx) error { return nil }); err != context.DeadlineExceeded {
		t.Fatalf("exhausted cache open slots returned %v", err)
	}
	select {
	case <-opened:
		t.Fatal("started another cache opener beyond the limit")
	default:
	}
}

func TestScriptStorageDeadlineDuringCommit(t *testing.T) {
	db := openStorageTestDB(t, filepath.Join(t.TempDir(), "cache.db"))
	defer db.Close()
	unblock := make(chan struct{})
	defer close(unblock)
	// OnCommit runs synchronously inside bbolt's Commit, after releasing its
	// writer lock. Hold three commits so the fourth call also tests the cap.
	for range scriptSlotCount {
		started := make(chan struct{})
		done := make(chan error, 1)
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		s := scriptStorage{ctx: ctx, database: func() cachefile.Database { return db }}
		go func() {
			done <- s.transact(true, func(tx *bbolt.Tx) error {
				tx.OnCommit(func() {
					close(started)
					<-unblock
				})
				return nil
			})
		}()
		select {
		case <-started:
		case <-ctx.Done():
			t.Fatal("transaction failed to reach commit")
		}
		select {
		case err := <-done:
			if err != context.DeadlineExceeded {
				t.Fatalf("blocked commit returned %v", err)
			}
		case <-time.After(time.Second):
			t.Fatal("storage timeout waited for an admitted commit")
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
	defer cancel()
	s := scriptStorage{ctx: ctx, database: func() cachefile.Database { return db }}
	ran := make(chan struct{})
	err := s.transact(true, func(*bbolt.Tx) error { close(ran); return nil })
	if err != context.DeadlineExceeded {
		t.Fatalf("pending commits must occupy all workers, got %v", err)
	}
	select {
	case <-ran:
		t.Fatal("admitted an excess write")
	default:
	}
}

func openStorageTestDB(t *testing.T, path string) *bbolt.DB {
	t.Helper()
	db, err := bbolt.Open(path, 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func storageTestVM(t *testing.T, db cachefile.Database, source string) *quickjs.Runtime {
	t.Helper()
	vm := quickjs.New()
	t.Cleanup(func() { _ = vm.Close() })
	s := scriptStorage{ctx: t.Context(), scope: []byte(scriptStorageScope(source)), database: func() cachefile.Database { return db }}
	if err := s.install(vm); err != nil {
		t.Fatal(err)
	}
	return vm
}

func expectStorageEval(t *testing.T, vm *quickjs.Runtime, expression, expected string) {
	t.Helper()
	result, err := vm.Eval(expression)
	if err != nil || result.String() != expected {
		t.Fatalf("storage evaluation: got %v, error %v, want %q", result, err, expected)
	}
}

func TestScriptStorageSurvivesReopenAndIsolatesScripts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	db := openStorageTestDB(t, path)
	vm := storageTestVM(t, db, "first script")
	expectStorageEval(t, vm, "storage.getItem('ключ') === null", "true")
	expectStorageEval(t, vm, "storage.setItem('ключ',''); storage.getItem('ключ') === ''", "true")
	expectStorageEval(t, vm, "storage.setItem('ключ','缓存'); storage.getItem('ключ')", "缓存")
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = openStorageTestDB(t, path)
	defer db.Close()
	expectStorageEval(t, storageTestVM(t, db, "other script"), "storage.getItem('ключ') === null", "true")
	vm = storageTestVM(t, db, "first script")
	expectStorageEval(t, vm, "storage.getItem('ключ')", "缓存")
	expectStorageEval(t, vm, "storage.removeItem('ключ'); storage.getItem('ключ') === null", "true")
}

func TestScriptStorageQuotaIsAtomic(t *testing.T) {
	db := openStorageTestDB(t, filepath.Join(t.TempDir(), "cache.db"))
	defer db.Close()
	large := strings.Repeat("x", maxScriptStorageBytes/2)
	var wg sync.WaitGroup
	errors := make(chan error, 2)
	for _, key := range []string{"a", "b"} {
		vm := storageTestVM(t, db, "shared")
		if err := vm.Set("large", large); err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := vm.Eval(fmt.Sprintf("storage.setItem('%s',large)", key))
			errors <- err
		}()
	}
	wg.Wait()
	if (<-errors == nil) == (<-errors == nil) {
		t.Fatal("exactly one writer must fit within the scope quota")
	}
	vm := storageTestVM(t, db, "shared")
	expectStorageEval(t, vm, "['a','b'].filter(k => storage.getItem(k) !== null).length", "1")
	expectStorageEval(t, vm, "let k=storage.getItem('a')===null?'b':'a'; storage.setItem(k, 'small'); storage.getItem(k)", "small")
}

func TestScriptStorageCallLimitsAndUnavailableDB(t *testing.T) {
	db := openStorageTestDB(t, filepath.Join(t.TempDir(), "cache.db"))
	defer db.Close()
	vm := storageTestVM(t, db, "limits")
	for _, expr := range []string{"storage.getItem({})", "storage.setItem('x',15)", "storage.getItem('k'.repeat(257))"} {
		if _, err := vm.Eval(expr); err == nil {
			t.Errorf("unexpected success for %s", expr)
		}
	}
	expr := fmt.Sprintf("for (let i=0;i<%d;i++) storage.setItem('one', 'value')", maxScriptStorageWrites)
	expectStorageEval(t, vm, expr, "undefined")
	if _, err := vm.Eval("storage.setItem('one', 'overflow')"); err == nil {
		t.Fatal("write budget exceeded")
	}
	expectStorageEval(t, vm, "storage.getItem('one')", "value")
	if _, err := storageTestVM(t, nil, "no database").Eval("storage.setItem('x','y')"); err == nil {
		t.Fatal("cache unavailable should report failure to persist")
	}
}
