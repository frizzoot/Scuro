package firewall

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadSettingsRefusesTextAfterTheSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "firewall.json")
	good := string(Settings{RouterUID: 1000, VMUIDFirst: 64000, VMUIDLast: 64015, HostPorts: []int{8080}}.JSON())
	for text, ok := range map[string]bool{good: true, good + "}": false, good + good: false, "{}": false} {
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadSettings(path); (err == nil) != ok {
			t.Errorf("%q: %v", text, err)
		}
	}
}
