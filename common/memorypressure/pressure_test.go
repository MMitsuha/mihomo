package memorypressure

import (
	"testing"
	"time"
)

func TestWarningDefersOnlyBackgroundWork(t *testing.T) {
	defer Reset()
	SetLevel(1)
	if !BackgroundPaused() {
		t.Fatal("background checks should pause during warning")
	}
	for i := 0; i < 100; i++ {
		slot, ok := ReserveSession()
		if !ok || !slot.Wait() {
			t.Fatal("warning restricted a new session")
		}
	}
	SetLevel(0)
	if BackgroundPaused() {
		t.Fatal("background checks remained paused after recovery")
	}
}

func TestCriticalBoundsAndSpacesNewSessions(t *testing.T) {
	defer Reset()
	start := time.Now()
	SetLevel(2)
	first, ok := ReserveSession()
	if !ok || !first.Wait() {
		t.Fatal("first session should proceed")
	}
	var waiting []Reservation
	for i := 0; i < 32; i++ {
		slot, ok := ReserveSession()
		if !ok {
			break
		}
		waiting = append(waiting, slot)
	}
	if len(waiting) == 0 || len(waiting) == 32 {
		t.Fatalf("expected bounded backlog, got %d", len(waiting))
	}
	if !waiting[0].Wait() || time.Since(start) < 10*time.Millisecond {
		t.Fatal("second session was not paced")
	}
	SetLevel(1)
	for _, slot := range waiting[1:] {
		if !slot.Wait() {
			t.Fatal("recovery discarded a pending session")
		}
	}
}

func TestTeardownCancelsQueuedSession(t *testing.T) {
	SetLevel(2)
	first, _ := ReserveSession()
	first.Wait()
	queued, ok := ReserveSession()
	if !ok {
		t.Fatal("expected a queued session")
	}
	Reset()
	if queued.Wait() {
		t.Fatal("session from stopped tunnel proceeded")
	}
}
