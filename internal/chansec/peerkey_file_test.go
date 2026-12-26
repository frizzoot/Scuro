package chansec

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestPersistentPeerKeyRefusesUnsafeFiles(t *testing.T) {
	for _, kind := range []string{"symlink", "fifo", "oversized"} {
		t.Run(kind, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "key")
			switch kind {
			case "symlink":
				target := filepath.Join(t.TempDir(), "target")
				if _, err := LoadOrCreateKey(target, "peer"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := syscall.Mkfifo(path, 0o600); err != nil {
					t.Fatal(err)
				}
			case "oversized":
				if err := os.WriteFile(path, []byte(peerKeyMagic+strings.Repeat("x", 1<<20)), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := LoadOrCreateKey(path, "peer"); err == nil {
				t.Fatal("unsafe key accepted")
			}
			if _, err := os.Lstat(path); err != nil {
				t.Fatal("unsafe state removed instead of retained", err)
			}
		})
	}
}

// A start that was cut short while it made the key does not stop the next one.
func TestPersistentPeerKeyIsWholeOrMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path+".new", []byte(peerKeyMagic+"half"), 0o600); err != nil {
		t.Fatal(err)
	}
	first, err := LoadOrCreateKey(path, "peer")
	if err != nil {
		t.Fatal(err)
	}
	again, err := LoadOrCreateKey(path, "peer")
	if err != nil || !again.Public.Equal(first.Public) {
		t.Fatalf("the key did not stay: %v", err)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), "*")); len(left) != 1 {
		t.Errorf("files left behind: %v", left)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, %v", st.Mode(), err)
	}
}
