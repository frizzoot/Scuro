package dashboard

import (
	"path/filepath"
	"testing"

	"scuro/internal/olddata"
	"scuro/internal/strictjson"
)

func TestReadOldSettings(t *testing.T) {
	olddata.Each(t, func(t *testing.T, old olddata.Release) {
		got, err := loadDashSettings(filepath.Join(old.Dir(t, "user"), "dashboard.json"))
		want := dashSettings{RefreshSeconds: 5, StartSection: "all", ReadOnly: true, Activity: "off", MessageSeconds: 12, StartScreen: "host",
			AfterStart: "list", IdleLockMinutes: 15, Sort: "state", Clock: "12", Theme: "Nord", Mouse: "off"}
		if err != nil || got != want {
			t.Errorf("the settings are %+v (%v)", got, err)
		}
	})
}

func TestReadOldTerminalTheme(t *testing.T) {
	got, err := loadDashSettings(filepath.Join(olddata.Alpha4.Dir(t, "user"), "terminal-theme.json"))
	if want := (dashSettings{RefreshSeconds: 2, Theme: themeTerminal}); err != nil || got != want {
		t.Errorf("the settings are %+v (%v)", got, err)
	}
}

func TestSettingsOfNewerVersion(t *testing.T) {
	path := filepath.Join(olddata.Alpha4.Dir(t, "user"), "dashboard.json")
	unchanged := olddata.Later(t, path, `"future_field":true`)
	if got, err := loadDashSettings(path); !strictjson.IsNewer(err) || got != (dashSettings{}) {
		t.Errorf("the settings are %+v (%v)", got, err)
	}
	unchanged()
}
