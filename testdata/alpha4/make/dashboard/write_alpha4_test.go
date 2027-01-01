package dashboard

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteAlpha4(t *testing.T) {
	s := dashSettings{RefreshSeconds: 2, Theme: themeTerminal}
	if err := s.valid(); err != nil {
		t.Fatal(err)
	}
	if err := saveDashSettings(filepath.Join(os.Getenv("SCURO_ALPHA1"), "user", "terminal-theme.json"), s); err != nil {
		t.Fatal(err)
	}
}
