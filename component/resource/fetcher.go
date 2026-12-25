package resource

import (
	"context"
	"io"
	"io/fs"
	"os"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/slowdown"
	"github.com/metacubex/mihomo/constant/features"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/log"

	"github.com/metacubex/fswatch"
	"github.com/samber/lo"
)

// lowMemoryParseMu serializes heavy provider payload parsing under
// with_low_memory so concurrent network downloads never inflate peak heap
// by parsing multiple large rule-sets or proxy lists simultaneously.
var lowMemoryParseMu sync.Mutex

type Parser[V any] func([]byte) (V, error)
type BundleFile func() (fs.File, error)

type Fetcher[V any] struct {
	ctx          context.Context
	ctxCancel    context.CancelFunc
	resourceType string
	name         string
	vehicle      P.Vehicle
	bundleFile   BundleFile

	metaMu    sync.RWMutex
	updatedAt time.Time
	hash      utils.HashType

	parser   Parser[V]
	interval time.Duration
	onUpdate func(V)

	watcherMu   sync.Mutex
	watcher     *fswatch.Watcher
	pullStarted bool
	closed      bool

	loadBufMutex sync.Mutex
	backoff      slowdown.Backoff
}

func (f *Fetcher[V]) Name() string {
	return f.name
}

func (f *Fetcher[V]) Context() context.Context {
	return f.ctx
}

func (f *Fetcher[V]) Vehicle() P.Vehicle {
	return f.vehicle
}

func (f *Fetcher[V]) VehicleType() P.VehicleType {
	return f.vehicle.Type()
}

func (f *Fetcher[V]) UpdatedAt() time.Time {
	f.metaMu.RLock()
	defer f.metaMu.RUnlock()
	return f.updatedAt
}

func (f *Fetcher[V]) getHash() utils.HashType {
	f.metaMu.RLock()
	defer f.metaMu.RUnlock()
	return f.hash
}

func (f *Fetcher[V]) setUpdatedAt(t time.Time) {
	f.metaMu.Lock()
	f.updatedAt = t
	f.metaMu.Unlock()
}

func (f *Fetcher[V]) setMeta(t time.Time, hash utils.HashType) {
	f.metaMu.Lock()
	f.updatedAt = t
	f.hash = hash
	f.metaMu.Unlock()
}

// InitialLocal loads from a local cached file or bundle file synchronously.
// When loaded is false (only for HTTP vehicles with no valid local cache or
// bundle), the caller should run InitialRemote to fetch over the network.
func (f *Fetcher[V]) InitialLocal() (V, bool, error) {
	if stat, fErr := os.Stat(f.vehicle.Path()); fErr == nil {
		// local file exists, use it first
		buf, readErr := os.ReadFile(f.vehicle.Path())
		if readErr == nil {
			modTime := stat.ModTime()
			contents, _, err := f.loadBuf(buf, utils.MakeHash(buf), false)
			buf = nil

			if err == nil {
				f.setUpdatedAt(modTime) // reset updatedAt to file's modTime
				err = f.startPullLoop(f.interval > 0 && time.Since(modTime) > f.interval)
				if err != nil {
					return lo.Empty[V](), true, err
				}
				return contents, true, nil
			}
		}
	}

	// parse local file error, fallback to bundle file
	if f.bundleFile != nil {
		// bundle file exists, use it first
		if file, fErr := f.bundleFile(); fErr == nil {
			buf, readErr := io.ReadAll(file)
			var modTime time.Time
			if stat, sErr := file.Stat(); sErr == nil {
				modTime = stat.ModTime()
			}
			_ = file.Close()
			if readErr == nil {
				contents, _, err := f.loadBuf(buf, utils.MakeHash(buf), true)
				buf = nil

				if err == nil {
					f.setUpdatedAt(modTime) // reset updatedAt to file's modTime
					log.Infoln("[Provider] %s extract successful from bundle file", f.Name())
					err = f.startPullLoop(f.interval > 0 && time.Since(modTime) > f.interval)
					if err != nil {
						return lo.Empty[V](), true, err
					}
					return contents, true, nil
				}
				log.Warnln("[Provider] %s read bundle file error: %s", f.Name(), err.Error())
			} else {
				log.Warnln("[Provider] %s read bundle file error: %s", f.Name(), readErr.Error())
			}
		} else {
			log.Warnln("[Provider] %s read bundle file error: %s", f.Name(), fErr.Error())
		}
	}

	if f.vehicle.Type() == P.HTTP {
		return lo.Empty[V](), false, nil
	}

	contents, err := f.InitialRemote()
	return contents, true, err
}

// InitialRemote fetches initial content from the vehicle and starts the
// background refresh/retry loop even if the initial fetch fails.
func (f *Fetcher[V]) InitialRemote() (V, error) {
	if err := f.ctx.Err(); err != nil {
		return lo.Empty[V](), err
	}

	contents, _, updateErr := f.Update()
	if err := f.ctx.Err(); err != nil {
		return lo.Empty[V](), err
	}

	// start the pull loop even if f.Update() failed
	err := f.startPullLoop(false)
	if err != nil {
		return lo.Empty[V](), err
	}

	if updateErr != nil {
		return lo.Empty[V](), updateErr
	}

	return contents, nil
}

func (f *Fetcher[V]) Initial() (V, error) {
	contents, loaded, err := f.InitialLocal()
	if err != nil || loaded {
		return contents, err
	}
	return f.InitialRemote()
}

func (f *Fetcher[V]) Update() (V, bool, error) {
	buf, hash, err := f.vehicle.Read(f.ctx, f.getHash())
	if err != nil {
		f.backoff.AddAttempt() // add a failed attempt to backoff
		return lo.Empty[V](), false, err
	}
	contents, same, err := f.loadBuf(buf, hash, f.vehicle.Type() != P.File)
	buf = nil
	return contents, same, err
}

func (f *Fetcher[V]) SideUpdate(buf []byte) (V, bool, error) {
	return f.loadBuf(buf, utils.MakeHash(buf), true)
}

func (f *Fetcher[V]) loadBuf(buf []byte, hash utils.HashType, updateFile bool) (V, bool, error) {
	f.loadBufMutex.Lock()
	defer f.loadBufMutex.Unlock()

	if err := f.ctx.Err(); err != nil {
		return lo.Empty[V](), false, err
	}

	now := time.Now()
	if f.getHash().Equal(hash) {
		if updateFile {
			_ = os.Chtimes(f.vehicle.Path(), now, now)
		}
		f.setUpdatedAt(now)
		f.backoff.Reset() // no error, reset backoff
		return lo.Empty[V](), true, nil
	}

	if buf == nil { // f.hash has been changed between f.vehicle.Read but should not happen (cause by concurrent)
		return lo.Empty[V](), true, nil
	}

	var contents V
	var err error
	if features.WithLowMemory {
		lowMemoryParseMu.Lock()
		if ctxErr := f.ctx.Err(); ctxErr != nil {
			lowMemoryParseMu.Unlock()
			return lo.Empty[V](), false, ctxErr
		}
		contents, err = f.parser(buf)
		lowMemoryParseMu.Unlock()
	} else {
		contents, err = f.parser(buf)
	}
	if err != nil {
		f.backoff.AddAttempt() // add a failed attempt to backoff
		return lo.Empty[V](), false, err
	}
	if err := f.ctx.Err(); err != nil {
		return lo.Empty[V](), false, err
	}
	f.backoff.Reset() // no error, reset backoff

	if updateFile {
		if err = f.vehicle.Write(buf); err != nil {
			return lo.Empty[V](), false, err
		}
	}
	buf = nil
	f.setMeta(now, hash)

	if f.onUpdate != nil {
		f.onUpdate(contents)
	}

	return contents, false, nil
}

func (f *Fetcher[V]) Close() error {
	f.ctxCancel()
	f.watcherMu.Lock()
	f.closed = true
	watcher := f.watcher
	f.watcher = nil
	f.watcherMu.Unlock()
	if watcher != nil {
		_ = watcher.Close()
	}
	return nil
}

func (f *Fetcher[V]) pullLoop(forceUpdate bool) {
	initialInterval := f.interval
	if updatedAt := f.UpdatedAt(); !updatedAt.IsZero() {
		if remaining := f.interval - time.Since(updatedAt); remaining > 0 && remaining < initialInterval {
			initialInterval = remaining
		}
	}

	if forceUpdate {
		if f.ctx.Err() != nil {
			return
		}
		log.Warnln("[Provider] %s not updated for a long time, force refresh", f.Name())
		f.updateWithLog()
		initialInterval = f.interval
	}
	if attempt := f.backoff.Attempt(); attempt > 0 { // f.Update() was failed, decrease the interval from backoff to achieve fast retry
		if duration := f.backoff.ForAttempt(attempt); duration < initialInterval {
			initialInterval = duration
		}
	}

	timer := time.NewTimer(initialInterval)
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
			f.updateWithLog()
			interval := f.interval
			if attempt := f.backoff.Attempt(); attempt > 0 { // f.Update() was failed, decrease the interval from backoff to achieve fast retry
				if duration := f.backoff.ForAttempt(attempt); duration < interval {
					interval = duration
				}
			}
			timer.Reset(interval)
		case <-f.ctx.Done():
			return
		}
	}
}

func (f *Fetcher[V]) retryInitialLoop() {
	for {
		attempt := f.backoff.Attempt()
		if attempt == 0 {
			return
		}
		timer := time.NewTimer(f.backoff.ForAttempt(attempt))
		select {
		case <-timer.C:
		case <-f.ctx.Done():
			timer.Stop()
			return
		}
		timer.Stop()
		if f.ctx.Err() != nil {
			return
		}
		_, _, err := f.Update()
		if err != nil {
			log.Errorln("[Provider] %s pull error: %s", f.Name(), err.Error())
			continue
		}
		log.Infoln("[Provider] %s's content update", f.Name())
		return
	}
}

func (f *Fetcher[V]) startPullLoop(forceUpdate bool) (err error) {
	f.watcherMu.Lock()
	if f.closed || f.pullStarted {
		f.watcherMu.Unlock()
		return nil
	}
	// pull contents automatically
	if f.vehicle.Type() == P.File {
		watcher, err := fswatch.NewWatcher(fswatch.Options{
			Path:     []string{f.vehicle.Path()},
			Callback: f.updateCallback,
		})
		if err != nil {
			f.watcherMu.Unlock()
			return err
		}
		err = watcher.Start()
		if err != nil {
			_ = watcher.Close()
			f.watcherMu.Unlock()
			return err
		}
		f.watcher = watcher
		f.pullStarted = true
		f.watcherMu.Unlock()
		return nil
	}
	f.pullStarted = true
	f.watcherMu.Unlock()

	if f.interval > 0 {
		go f.pullLoop(forceUpdate)
	} else if f.backoff.Attempt() > 0 {
		go f.retryInitialLoop()
	}
	return nil
}

func (f *Fetcher[V]) updateCallback(path string) {
	f.updateWithLog()
}

func (f *Fetcher[V]) updateWithLog() {
	_, same, err := f.Update()
	if err != nil {
		log.Errorln("[Provider] %s pull error: %s", f.Name(), err.Error())
		return
	}

	if same {
		log.Debugln("[Provider] %s's content doesn't change", f.Name())
		return
	}

	log.Infoln("[Provider] %s's content update", f.Name())
}

func NewFetcher[V any](name string, interval time.Duration, vehicle P.Vehicle, bundleFile BundleFile, parser Parser[V], onUpdate func(V)) *Fetcher[V] {
	ctx, cancel := context.WithCancel(context.Background())
	minBackoff := 10 * time.Second
	maxBackoff := interval
	if interval > 0 && interval < minBackoff {
		minBackoff = interval
	}
	if maxBackoff <= 0 {
		maxBackoff = 5 * time.Minute
	}
	return &Fetcher[V]{
		ctx:        ctx,
		ctxCancel:  cancel,
		name:       name,
		bundleFile: bundleFile,
		vehicle:    vehicle,
		parser:     parser,
		onUpdate:   onUpdate,
		interval:   interval,
		backoff: slowdown.Backoff{
			Factor: 2,
			Jitter: false,
			Min:    minBackoff,
			Max:    maxBackoff,
		},
	}
}
