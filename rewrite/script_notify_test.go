package rewrite

import (
	"context"
	"testing"

	quickjs "github.com/go-quickjs/go-quickjs"
)

func TestScriptNotificationDelivery(t *testing.T) {
	vm := quickjs.New()
	defer vm.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := installScriptNotifications(ctx, vm); err != nil {
		t.Fatal(err)
	}
	check := func(expression, want string) {
		t.Helper()
		got, err := vm.Eval(expression)
		if err != nil || got.String() != want {
			t.Fatalf("%s: got %v, err %v, want %s", expression, got, err, want)
		}
	}
	check("notify('title', 'body')", "false")
	calls := 0
	SetScriptNotifier(func(title, body string) bool {
		calls++
		if title != "天気" || body != "☀️" {
			t.Fatalf("unexpected notification %q %q", title, body)
		}
		return true
	})
	t.Cleanup(func() { SetScriptNotifier(nil) })
	check("notify('天気', '☀️')", "true")
	for _, expr := range []string{"notify('', 'body')", "notify('title', {})", "notify('title', 'x'.repeat(4097))"} {
		if _, err := vm.Eval(expr); err == nil {
			t.Errorf("%s should fail", expr)
		}
	}
	cancel()
	if _, err := vm.Eval("notify('天気', '☀️')"); err == nil {
		t.Error("notification accepted after cancellation")
	}
	if calls != 1 {
		t.Fatalf("platform received %d notifications, want one", calls)
	}
}

func TestScriptTaskNotificationQuota(t *testing.T) {
	delivered := 0
	SetScriptNotifier(func(_, _ string) bool {
		delivered++
		return true
	})
	t.Cleanup(func() { SetScriptNotifier(nil) })
	source := `function run(event, done) {
		let accepted = 0
		for (let i = 0; i < 5; i++) {
			if (notify("Status", event.trigger)) accepted++
		}
		done(String(accepted))
	}`
	for _, trigger := range []string{"manual", "cron"} {
		result, err := RunScriptTask(context.Background(), source, trigger, "", nil)
		if err != nil || result != "4" {
			t.Fatalf("%s: got %q, %v", trigger, result, err)
		}
	}
	if delivered != 8 {
		t.Fatalf("platform received %d notifications, want 8", delivered)
	}
}
