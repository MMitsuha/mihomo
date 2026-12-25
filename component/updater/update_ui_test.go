package updater

import (
	"os"
	"path/filepath"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

func TestAutoDownloadUISkipsWhenURLIsEmpty(t *testing.T) {
	dir := t.TempDir()
	prev := C.Path.HomeDir()
	C.SetHomeDir(dir)
	t.Cleanup(func() { C.SetHomeDir(prev) })

	for _, tc := range []struct {
		name           string
		externalUI     string
		externalUIURL  string
		externalUIName string
	}{
		{"empty url with ui path", "ui", "", ""},
		{"whitespace url with ui name", "ui", "   ", "metacubexd"},
		{"empty url with ui name only", "", "", "metacubexd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u := NewUiUpdater(tc.externalUI, tc.externalUIURL, tc.externalUIName)
			u.AutoDownloadUI()
			if entries, err := os.ReadDir(filepath.Join(dir, "ui")); err == nil && len(entries) > 0 {
				t.Fatalf("unexpected files downloaded into ui dir: %v", entries)
			}
		})
	}
}
