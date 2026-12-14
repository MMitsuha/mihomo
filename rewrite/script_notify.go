package rewrite

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"sync"

	quickjs "github.com/go-quickjs/go-quickjs"
)

var scriptNotifications struct {
	sync.RWMutex
	send func(title, body string) bool
	rich func(ScriptNotification) bool
}

type ScriptNotification struct {
	Title       string `json:"title"`
	Subtitle    string `json:"subtitle,omitempty"`
	Body        string `json:"body"`
	OpenURL     string `json:"openURL,omitempty"`
	Clipboard   string `json:"clipboard,omitempty"`
	MediaURL    string `json:"mediaURL,omitempty"`
	MediaBase64 string `json:"mediaBase64,omitempty"`
	Sound       bool   `json:"sound"`
	ModuleID    string `json:"-"`
}

func SetRichScriptNotifier(send func(ScriptNotification) bool) {
	scriptNotifications.Lock()
	defer scriptNotifications.Unlock()
	scriptNotifications.rich = send
}

// SetScriptNotifier installs the platform notification queue. Its callback must
// return promptly. A nil callback disconnects the platform at tunnel teardown.
func SetScriptNotifier(send func(title, body string) bool) {
	scriptNotifications.Lock()
	defer scriptNotifications.Unlock()
	scriptNotifications.send = send
}

func installScriptNotifications(ctx context.Context, vm *quickjs.Runtime) error {
	return installModuleNotifications(ctx, vm, "", nil)
}

func installModuleNotifications(ctx context.Context, vm *quickjs.Runtime, moduleID string, hosts []string) error {
	const maxPerInvocation = 4
	sent := 0
	setup, err := vm.EvalContext(ctx, `send => {
		const encode=JSON.stringify
		globalThis.notify=(title,body,options={}) => {
			if (typeof options === "string") options={url:options}
			options = options || {}
			const pick = (...keys) => {
				for (const key of keys) if (typeof options[key] === "string") return options[key]
				return ""
			}
			return send(title,body,encode({
				subtitle: pick("subtitle"),
				openURL:pick("open-url","openUrl","openURL","url"),
				clipboard:options.action==="clipboard" ? pick("text") : pick("update-pasteboard","clipboard"),
				mediaURL:pick("media-url","mediaUrl","mediaURL"),
				mediaBase64:pick("media-base64","mediaBase64"),
				sound:options.sound === true || options.sound === "default" || options.sound === 1
			}))
		}
	}`)
	if err != nil {
		return err
	}
	_, err = setup.CallContext(ctx, func(titleValue, bodyValue, options quickjs.Value) (bool, error) {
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
		var note ScriptNotification
		raw := options.String()
		if len(raw) > 400<<10 || json.Unmarshal([]byte(raw), &note) != nil || len(note.Subtitle) > 512 || len(note.Clipboard) > 4096 {
			return false, errors.New("invalid notification options")
		}
		note.Title, note.Body, note.ModuleID = title, body, moduleID
		if !notificationURL(note.OpenURL, false, nil) {
			note.OpenURL = ""
		}
		if !notificationURL(note.MediaURL, true, hosts) {
			note.MediaURL = ""
		}
		if note.MediaBase64 != "" {
			note.MediaURL = ""
		}
		scriptNotifications.RLock()
		send, rich := scriptNotifications.send, scriptNotifications.rich
		scriptNotifications.RUnlock()
		if rich != nil {
			if !rich(note) {
				return false, nil
			}
		} else if send == nil || !send(title, strings.TrimPrefix(note.Subtitle+"\n"+body, "\n")) {
			return false, nil
		}
		sent++
		return true, nil
	})
	return err
}

func notificationURL(raw string, media bool, hosts []string) bool {
	if raw == "" || len(raw) > 2048 || strings.ContainsAny(raw, "\\\r\n") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Scheme != "https" {
		return false
	}
	return !media || (&scriptNetwork{hosts: hosts}).permits(u)
}
