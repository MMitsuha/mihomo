package route

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/http/httptest"
	C "github.com/metacubex/mihomo/constant"
)

// A server response writer supplies per-request read deadlines. Record them
// without depending on wall-clock sleeps to exercise the guarded upload.
type reloadResponseRecorder struct {
	*httptest.ResponseRecorder
	deadline time.Time
}

func (w *reloadResponseRecorder) SetReadDeadline(t time.Time) error {
	w.deadline = t
	return nil
}

func TestConfigReloadHandlerCanRefuseBeforeReadingRequest(t *testing.T) {
	const invalidJSON = "this must not be decoded before admission"
	w := &reloadResponseRecorder{ResponseRecorder: httptest.NewRecorder()}
	SetConfigReloadHandler(func(ctx context.Context, body io.Reader, length int64, force bool) (int, error) {
		if length != int64(len(invalidJSON)) || !force {
			t.Errorf("length=%d force=%t", length, force)
		}
		if w.deadline.IsZero() {
			t.Error("reading a guarded upload without a deadline")
		}
		return 507, errors.New("insufficient headroom")
	})
	defer SetConfigReloadHandler(nil)
	r := httptest.NewRequest("PUT", "/?force=true", strings.NewReader(invalidJSON))
	configRouter().ServeHTTP(w, r)
	if w.Code != 507 || !strings.Contains(w.Body.String(), "insufficient headroom") {
		t.Fatalf("refusal: HTTP %d %s", w.Code, w.Body)
	}
	if !w.deadline.IsZero() {
		t.Fatal("the request's read deadline persisted after the handler returned")
	}
}

func TestDecodeConfigReload(t *testing.T) {
	configDir := t.TempDir()
	oldHome := C.Path.HomeDir()
	C.SetHomeDir(configDir)
	t.Cleanup(func() { C.SetHomeDir(oldHome) })
	file := filepath.Join(configDir, "selected.yaml")
	for _, tc := range []struct {
		name, body, path, payload string
		wantErr                   bool
	}{
		{"invalid JSON", "{", "", "", true},
		{"inline wins over relative path", `{"path":"ignored","payload":"rules: []"}`, "", "rules: []", false},
		{"default file", "{}", C.Path.Config(), "", false},
		{"relative path", `{"path":"relative.yaml"}`, "", "", true},
		{"explicit path", fmt.Sprintf(`{"path":%q}`, file), file, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, payload, err := DecodeConfigReload(strings.NewReader(tc.body))
			if (err != nil) != tc.wantErr || path != tc.path || payload != tc.payload {
				t.Fatalf("path=%q payload=%q err=%v", path, payload, err)
			}
		})
	}
	if unsafe := filepath.Join(filepath.Dir(configDir), "outside.yaml"); !C.Path.IsSafePath(unsafe) {
		_, _, err := DecodeConfigReload(strings.NewReader(fmt.Sprintf(`{"path":%q}`, unsafe)))
		if err == nil {
			t.Fatalf("accepted path outside home: %s", unsafe)
		}
	}
}
