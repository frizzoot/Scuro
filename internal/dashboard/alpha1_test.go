package dashboard

import (
	"path/filepath"
	"testing"

	"scuro/internal/alpha1test"
)

func TestReadAlpha1Settings(t *testing.T) {
	got, err := loadDashSettings(filepath.Join(alpha1test.Dir(t, "user"), "dashboard.json"))
	want := dashSettings{RefreshSeconds: 5, StartSection: "all", ReadOnly: true, Activity: "off", MessageSeconds: 12, StartScreen: "host",
		AfterStart: "list", IdleLockMinutes: 15, Sort: "state", Clock: "12", Theme: "Nord", Mouse: "off"}
	if err != nil || got != want {
		t.Errorf("the settings are %+v (%v)", got, err)
	}
}
