package scriptjob

import (
	"context"
	"errors"
	"testing"

	"github.com/metacubex/mihomo/rewrite"
)

func TestNotificationDispatchIsScopedToActiveOwner(t *testing.T) {
	var sent []string
	rewrite.SetScriptNotifier(func(title, body string) bool {
		sent = append(sent, title+"/"+body)
		return true
	})
	defer rewrite.SetScriptNotifier(nil)
	const js = `function run(event) { notify(event.trigger, JSON.parse(event.input).id); return "" }`
	off := false
	defs, err := Parse([]RawDefinition{
		{ModuleID: "a", Name: "A", Kind: "event", Event: "notification", Script: js},
		{ModuleID: "a", Name: "A disabled", Enabled: &off, Kind: "event", Event: "notification", Script: js},
		{ModuleID: "a", Name: "A other", Kind: "event", Event: "wake", Script: js},
		{ModuleID: "b", Name: "B", Kind: "event", Event: "notification", Script: js},
	})
	if err != nil {
		t.Fatal(err)
	}
	var r Registry
	r.Replace(defs)
	defer r.Replace(nil)
	const input = `{"event":"notification","id":"1"}`
	for _, id := range []string{"", "missing"} {
		if err := r.RunNotification(t.Context(), id, input); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("unknown %q: %v", id, err)
		}
	}
	for _, input := range []string{"", `{}`, `{"event":"wake"}`} {
		if err := r.RunNotification(t.Context(), "a", input); err == nil {
			t.Fatalf("accepted %s", input)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := r.RunNotification(ctx, "a", input); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled request: %v", err)
	}
	if err := r.RunNotification(t.Context(), "a", input); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 1 || sent[0] != "event/1" {
		t.Fatalf("wrong notification dispatch %v", sent)
	}
	r.Replace(nil)
	if err := r.RunNotification(t.Context(), "a", input); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("revoked owner: %v", err)
	}
}
