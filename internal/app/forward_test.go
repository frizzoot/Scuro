package app

import (
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStartForwardKeepsTheKeyOfARunningForward(t *testing.T) {
	key := filepath.Join(t.TempDir(), "forward.key")
	if err := os.WriteFile(key, []byte("first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := ForwardArgs{Name: "vm", Port: 8080, Listen: "127.0.0.1:8080", KeyFile: key}
	// systemd-run fails like this when the unit is already loaded.
	if rc := startForward("u.service", a, io.Discard, io.Discard, func() int { return 1 }); rc != 1 {
		t.Errorf("exit %d, want 1", rc)
	}
	if got, err := os.ReadFile(key); err != nil || string(got) != "first\n" {
		t.Errorf("the key of the running forward changed: %q %v", got, err)
	}
}

func TestStartForwardWaitsForANewKey(t *testing.T) {
	for _, stale := range []bool{false, true} {
		key := filepath.Join(t.TempDir(), "forward.key")
		if stale {
			if err := os.WriteFile(key, []byte("old\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		a := ForwardArgs{Name: "vm", Port: 8080, Listen: "127.0.0.1:8080", KeyFile: key}
		written := make(chan error, 1)
		rc := startForward("u.service", a, io.Discard, io.Discard, func() int {
			go func() {
				time.Sleep(150 * time.Millisecond)
				os.Remove(key)
				written <- os.WriteFile(key, []byte("new\n"), 0o600)
			}()
			return 0
		})
		got, _ := os.ReadFile(key)
		if rc != 0 || string(got) != "new\n" {
			t.Errorf("stale key %v: exit %d with key %q, want the new key", stale, rc, got)
		}
		if err := <-written; err != nil {
			t.Fatal(err)
		}
	}
}
