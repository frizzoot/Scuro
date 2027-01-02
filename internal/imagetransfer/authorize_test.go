package imagetransfer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// sudo -v is only for a user whose commands need a password.
func TestAuthorizeAsksOnlyWhenNeeded(t *testing.T) {
	old := sudoPath
	t.Cleanup(func() { sudoPath = old })
	for _, c := range []struct {
		name, free, ask string
		want            string
		ok              bool
	}{
		{"no password needed", "exit 0", "exit 1", "-n -- /usr/bin/true", true},
		{"password given", "exit 1", "exit 0", "-n -- /usr/bin/true\n-v", true},
		{"password refused", "exit 1", "exit 1", "-n -- /usr/bin/true\n-v", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			log := filepath.Join(dir, "log")
			sudoPath = filepath.Join(dir, "sudo")
			script := "#!/bin/sh\necho \"$*\" >> " + log + "\n[ \"$1\" = -n ] && " + c.free + "\n" + c.ask + "\n"
			if err := os.WriteFile(sudoPath, []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			err := authorize(t.Context())
			calls, _ := os.ReadFile(log)
			if (err == nil) != c.ok || strings.TrimSpace(string(calls)) != c.want {
				t.Errorf("err %v, calls %q", err, calls)
			}
		})
	}
}
