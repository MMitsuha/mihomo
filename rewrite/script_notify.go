package rewrite

import (
	"context"
	"errors"
	"sync"

	quickjs "github.com/go-quickjs/go-quickjs"
)

var scriptNotifications struct {
	sync.RWMutex
	send func(title, body string) bool
}

// SetScriptNotifier installs the platform notification queue. Its callback must
// return promptly. A nil callback disconnects the platform at tunnel teardown.
func SetScriptNotifier(send func(title, body string) bool) {
	scriptNotifications.Lock()
	defer scriptNotifications.Unlock()
	scriptNotifications.send = send
}

func installScriptNotifications(ctx context.Context, vm *quickjs.Runtime) error {
	const maxPerInvocation = 4
	sent := 0
	return vm.Set("notify", func(titleValue, bodyValue quickjs.Value) (bool, error) {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if !titleValue.IsString() || !bodyValue.IsString() {
			return false, errors.New("notify expects a title and body string")
		}
		title, body := titleValue.String(), bodyValue.String()
		if len(title) == 0 || len(title) > 256 || len(body) > 4096 {
			return false, errors.New("notify expects a 1–256 byte title and up to 4096 body bytes")
		}
		if sent == maxPerInvocation {
			return false, nil
		}
		scriptNotifications.RLock()
		send := scriptNotifications.send
		scriptNotifications.RUnlock()
		if send == nil || !send(title, body) {
			return false, nil
		}
		sent++
		return true, nil
	})
}
