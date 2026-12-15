package scriptjob

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

const echo = "function run(event) { return event.trigger + '/' + event.input }"

func TestParseDisabledAndInvalidJobs(t *testing.T) {
	off := false
	defs, err := Parse([]RawDefinition{{Enabled: &off}, {Name: "self-test", Script: echo, Cron: "0 */4 * * 1-5"}})
	if err != nil || len(defs) != 1 {
		t.Fatalf("parsed %v, %v", defs, err)
	}
	for _, expr := range []string{"* * * * * *", "TZ=Europe/Berlin", "61 * * * *", "*/0 * * * *"} {
		if _, err = Parse([]RawDefinition{{Name: "test", Script: echo, Cron: expr}}); err == nil || !strings.Contains(err.Error(), "mitm.jobs[0].cron") {
			t.Errorf("invalid cron %q returned %v", expr, err)
		}
	}
	good := RawDefinition{Name: "test", Script: echo}
	for field, bad := range map[string]RawDefinition{
		"name": good, "script": {Name: "bad", Script: "function{ "},
		"network-hosts": {Name: "bad", Script: echo, NetworkHosts: []string{"*"}},
	} {
		if _, err = Parse([]RawDefinition{good, bad}); err == nil || !strings.Contains(err.Error(), "mitm.jobs[1]."+field) {
			t.Errorf("invalid %s returned %v", field, err)
		}
	}
}

func TestManualJobsAndSystemTimeZone(t *testing.T) {
	defs, err := Parse([]RawDefinition{{Name: "A", Script: echo}, {Name: "B", Cron: "0 9 * * *", Script: echo}})
	if err != nil {
		t.Fatal(err)
	}
	var r Registry
	r.Replace(defs)
	defer r.Replace(nil)
	jobs := r.List()
	if len(jobs) != 2 || jobs[0].Name != "A" || jobs[1].Name != "B" || jobs[1].Cron != "0 9 * * *" ||
		jobs[0].ID == "" || jobs[1].ID == "" || jobs[0].ID == jobs[1].ID {
		t.Fatal(jobs)
	}
	if result, err := r.Run(t.Context(), "B", jobs[1].ID, "你好"); err != nil || result != "manual/你好" {
		t.Fatalf("manual result %q, %v", result, err)
	}
	if _, err := r.Run(t.Context(), "B", jobs[0].ID, ""); err == nil {
		t.Fatal("another job's identity was accepted")
	}
	for _, offset := range []int{8, -4} {
		r.SetLocation(time.FixedZone("device", offset*3600))
		entries := r.clock.Entries()
		if len(entries) != 1 || entries[0].Next.UTC().Hour() != 9-offset {
			t.Fatalf("next run in zone %+d: %v", offset, entries)
		}
		if !slices.Equal(r.List(), jobs) {
			t.Fatal("changing the scheduler time zone changed job identities")
		}
	}
	old := r.jobs["B"]
	r.Replace(defs[:1])
	if _, err := r.Run(t.Context(), "B", jobs[1].ID, ""); err == nil {
		t.Fatal("removed job was available after reload")
	}
	if _, err := old.run(t.Context(), "manual", ""); err != context.Canceled {
		t.Fatalf("stale job ran after reload: %v", err)
	}
}

// startSoon exercises the scheduler's real timer without waiting for a clock minute.
type startSoon struct{ started bool }

func (s *startSoon) Next(now time.Time) time.Time {
	if !s.started {
		s.started = true
		return now.Add(10 * time.Millisecond)
	}
	return time.Time{}
}

func TestCronRunCancelledDuringReload(t *testing.T) {
	started := make(chan string, 1)
	cancelled := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started <- r.URL.Query().Get("trigger")
		<-r.Context().Done()
		close(cancelled)
	}))
	defer server.Close()
	source := fmt.Sprintf(`function run(event, done) {
		proxycat.http({url: %q + "?trigger=" + event.trigger}, () => done("finished"))
	}`, server.URL)
	var r Registry
	defs, err := Parse([]RawDefinition{{Name: "job", Script: source, NetworkHosts: []string{"127.0.0.1"}}})
	if err != nil {
		t.Fatal(err)
	}
	defs[0].schedule = &startSoon{}
	r.Replace(defs)
	defer r.Replace(nil)
	select {
	case got := <-started:
		if got != "cron" {
			t.Fatalf("scheduled script received %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("scheduled job did not run")
	}
	if _, err := r.Run(t.Context(), "job", r.List()[0].ID, ""); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("overlap result: %v", err)
	}
	r.Replace(nil)
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("old profile's network call survived stop")
	}
	if len(r.List()) != 0 || r.clock != nil {
		t.Fatal("stop retained active jobs")
	}
}
