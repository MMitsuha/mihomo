// Package memorypressure controls optional process-wide admission limits for
// memory-constrained tunnel hosts. Its zero state leaves the core unrestricted.
package memorypressure

import (
	"sync"
	"sync/atomic"
	"time"
)

const (
	warning  = 1
	critical = 2
	// Allow one new session per slot, with at most 200 ms of queued work.
	sessionSpacing = 25 * time.Millisecond
	maxWaiting     = 8
)

var (
	level   atomic.Int32
	mu      sync.Mutex
	current *sessionQueue
)

type sessionQueue struct {
	done    chan struct{}
	next    time.Time
	waiting int
	stopped bool
}

// SetLevel selects normal (0), warning (1), or critical (2) pressure.
// Leaving critical pressure releases queued sessions immediately.
func SetLevel(n int) {
	updateLevel(min(max(n, 0), critical), false)
}

// Reset cancels pending session starts during tunnel teardown.
func Reset() {
	updateLevel(0, true)
}

func updateLevel(n int, stop bool) {
	mu.Lock()
	defer mu.Unlock()
	switch {
	case n == critical && current == nil:
		current = &sessionQueue{done: make(chan struct{})}
	case n != critical && current != nil:
		current.stopped = stop
		close(current.done)
		current = nil
	}
	level.Store(int32(n))
}

func BackgroundPaused() bool { return level.Load() >= warning }

// Reservation represents a single new session. Call Wait exactly once after
// successful admission, outside NAT locks and packet receive loops.
type Reservation struct {
	queue *sessionQueue
	start time.Time
}

// ReserveSession never blocks on capacity. Existing UDP flows bypass it.
func ReserveSession() (Reservation, bool) {
	if level.Load() < critical {
		return Reservation{}, true
	}
	mu.Lock()
	defer mu.Unlock()
	q := current
	if q == nil {
		return Reservation{}, true
	}
	now := time.Now()
	if !q.next.After(now) {
		q.next = now.Add(sessionSpacing)
		return Reservation{}, true
	}
	if q.waiting >= maxWaiting || q.next.Sub(now) > maxWaiting*sessionSpacing {
		return Reservation{}, false
	}
	start := q.next
	q.next = start.Add(sessionSpacing)
	q.waiting++
	return Reservation{q, start}, true
}

func (r Reservation) Wait() bool {
	q := r.queue
	if q == nil {
		return true
	}
	timer := time.NewTimer(time.Until(r.start))
	defer timer.Stop()
	select {
	case <-q.done:
	case <-timer.C:
	}
	mu.Lock()
	q.waiting--
	stopped := q.stopped
	mu.Unlock()
	return !stopped
}
