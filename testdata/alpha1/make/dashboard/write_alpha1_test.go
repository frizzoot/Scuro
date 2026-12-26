package dashboard

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteAlpha1(t *testing.T) {
	s := dashSettings{RefreshSeconds: 5, StartSection: "all", ReadOnly: true, Activity: "off", MessageSeconds: 12, StartScreen: "host", AfterStart: "list", IdleLockMinutes: 15, Sort: "state", Clock: "12", Theme: "Nord", Mouse: "off"}
	if err := s.valid(); err != nil {
		t.Fatal(err)
	}
	if err := saveDashSettings(filepath.Join(os.Getenv("SCURO_ALPHA1"), "user", "dashboard.json"), s); err != nil {
		t.Fatal(err)
	}
}
