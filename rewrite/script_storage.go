package rewrite

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	quickjs "github.com/go-quickjs/go-quickjs"
	"github.com/metacubex/bbolt"
	"github.com/metacubex/mihomo/component/profile/cachefile"
)

const (
	maxScriptStorageBytes  = 256 << 10
	maxScriptStorageKeys   = 64
	maxScriptStorageWrites = 16
)

var (
	errScriptStorageUnavailable = errors.New("script storage unavailable")
	errScriptStorageQuota       = errors.New("script storage quota exceeded")
	scriptStorageWorkers        = make(chan struct{}, scriptSlotCount)
)

// The bucket name is fixed at compile time and cannot be selected by the script.
func scriptStorageScope(source string) string {
	hash := sha256.Sum256([]byte(source))
	return "mitm-script:" + hex.EncodeToString(hash[:])
}

type scriptStorage struct {
	ctx      context.Context
	scope    []byte
	database func() cachefile.Database
	writes   int
}

func installScriptStorage(ctx context.Context, vm *quickjs.Runtime, scope string) error {
	// Opening the profile cache is unnecessary for scripts that never use storage.
	s := &scriptStorage{ctx: ctx, scope: []byte(scope), database: func() cachefile.Database { return cachefile.Cache().DB }}
	return s.install(vm)
}

// Opening the cache, acquiring transaction locks, and committing to disk can
// all block. A worker owns its transaction until bbolt releases it. The VM
// waits only until its deadline and passes only copied Go data to workers.
func (s *scriptStorage) transact(writable bool, apply func(*bbolt.Tx) error) error {
	ctx := s.ctx
	select {
	case scriptStorageWorkers <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	done := make(chan error, 1)
	go func() {
		defer func() { <-scriptStorageWorkers }()
		done <- s.runTransaction(writable, apply)
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *scriptStorage) runTransaction(writable bool, apply func(*bbolt.Tx) error) error {
	if err := s.ctx.Err(); err != nil {
		return err
	}
	db := s.database()
	if db == nil {
		return errScriptStorageUnavailable
	}
	if err := s.ctx.Err(); err != nil {
		return err
	}
	run := db.View
	if writable {
		run = db.Update
	}
	var callbackErr error
	err := run(func(tx *bbolt.Tx) error {
		if callbackErr = s.ctx.Err(); callbackErr != nil {
			return callbackErr
		}
		callbackErr = apply(tx)
		if callbackErr == nil && writable {
			// Once admitted, a durable commit may finish after the script deadline.
			callbackErr = s.ctx.Err()
		}
		return callbackErr
	})
	if err != nil && callbackErr == nil {
		return errScriptStorageUnavailable
	}
	return err
}

func (s *scriptStorage) install(vm *quickjs.Runtime) error {
	return vm.Set("storage", map[string]any{
		"getItem":    s.getItem,
		"setItem":    s.setItem,
		"removeItem": s.removeItem,
	})
}

func storageKey(key quickjs.Value) ([]byte, error) {
	if !key.IsString() {
		return nil, errors.New("storage key must be a string")
	}
	text := key.String()
	if len(text) == 0 || len(text) > 256 {
		return nil, errors.New("storage key must be 1 to 256 UTF-8 bytes")
	}
	return []byte(text), nil
}

func (s *scriptStorage) getItem(key quickjs.Value) (*string, error) {
	k, err := storageKey(key)
	if err != nil {
		return nil, err
	}
	var result *string
	err = s.transact(false, func(tx *bbolt.Tx) error {
		if bucket := tx.Bucket(s.scope); bucket != nil {
			if value := bucket.Get(k); value != nil {
				text := string(value)
				result = &text
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

func (s *scriptStorage) setItem(key, value quickjs.Value) error {
	if !value.IsString() {
		return errors.New("storage value must be a string")
	}
	text := value.String()
	if len(text) > maxScriptStorageBytes {
		return errScriptStorageQuota
	}
	return s.update(key, &text)
}

func (s *scriptStorage) removeItem(key quickjs.Value) error {
	return s.update(key, nil)
}

func (s *scriptStorage) update(key quickjs.Value, value *string) error {
	k, err := storageKey(key)
	if err != nil {
		return err
	}
	if s.writes >= maxScriptStorageWrites {
		return errors.New("script storage write limit exceeded")
	}
	s.writes++
	err = s.transact(true, func(tx *bbolt.Tx) error { return s.apply(tx, k, value) })
	if err != nil && !errors.Is(err, errScriptStorageQuota) {
		return errScriptStorageUnavailable
	}
	return err
}

func (s *scriptStorage) apply(tx *bbolt.Tx, k []byte, value *string) error {
	if value == nil {
		if bucket := tx.Bucket(s.scope); bucket != nil {
			return bucket.Delete(k)
		}
		return nil
	}

	bucket, err := tx.CreateBucketIfNotExists(s.scope)
	if err != nil {
		return err
	}
	// Account for the replacement and every other entry inside the same
	// write transaction, so concurrent invocations cannot exceed the quota.
	size, count := len(k)+len(*value), 1
	cursor := bucket.Cursor()
	for name, data := cursor.First(); name != nil; name, data = cursor.Next() {
		if !bytes.Equal(name, k) {
			size += len(name) + len(data)
			count++
		}
	}
	if size > maxScriptStorageBytes || count > maxScriptStorageKeys {
		return errScriptStorageQuota
	}
	return bucket.Put(k, []byte(*value))
}
