package peer

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func administratorStoreTestDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "peers")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestAdministratorStoreUpdates(t *testing.T) {
	dir := administratorStoreTestDir(t)
	p := Peer{Name: "lab", Fingerprint: strings.Repeat("ab", 32)}
	if err := UpdateStore(dir, "add", p); err != nil {
		t.Fatal(err)
	}
	if err := UpdateStore(dir, "add", p); err == nil {
		t.Fatal("replaced existing pin")
	}
	if err := UpdateStore(dir, "address", Peer{Name: p.Name, Address: "ssh://user@host", Fingerprint: p.Fingerprint}); err == nil {
		t.Fatal("address accepted key material")
	}
	if err := UpdateStore(dir, "address", Peer{Name: p.Name, Address: "ssh://user@host"}); err != nil {
		t.Fatal(err)
	}
	s, err := LoadStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if s.Peers[0].Fingerprint != p.Fingerprint || s.Peers[0].PairedAt.IsZero() {
		t.Fatal("pin or creation time lost")
	}
	lock, err := os.OpenFile(filepath.Join(dir, ".peers.lock"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if err = UpdateStore(dir, "remove", Peer{Name: p.Name}); err == nil {
		t.Fatal("concurrent writer accepted")
	}
	syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	if err = UpdateStore(dir, "remove", Peer{Name: p.Name}); err != nil {
		t.Fatal(err)
	}
}

func TestStoreRefusesADirectoryBelowOneOfAnotherUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	shared := filepath.Join(t.TempDir(), "shared")
	os.Mkdir(shared, 0o755)
	p := Peer{Name: "lab", Fingerprint: strings.Repeat("ab", 32)}
	if err := UpdateStore(filepath.Join(shared, "ok"), "add", p); err != nil {
		t.Fatal(err)
	}
	os.Chown(shared, 1000, 1000)
	if err := UpdateStore(filepath.Join(shared, "ok"), "remove", Peer{Name: "lab"}); err == nil {
		t.Error("changed a store below a directory of another user")
	}
	os.Chown(shared, 0, 0)
	os.Chmod(shared, 0o777)
	if err := UpdateStore(filepath.Join(shared, "new"), "add", p); err == nil {
		t.Error("made a store below a directory that everyone can write")
	}
}

func TestStoreRefusesUnsafeFiles(t *testing.T) {
	for _, kind := range []string{"link", "fifo", "writable", "trailing"} {
		t.Run(kind, func(t *testing.T) {
			dir := administratorStoreTestDir(t)
			p := filepath.Join(dir, StoreFile)
			data := []byte(`{"version":2,"peers":[]}`)
			switch kind {
			case "link":
				target := filepath.Join(t.TempDir(), "target")
				os.WriteFile(target, data, 0o644)
				os.Symlink(target, p)
			case "fifo":
				syscall.Mkfifo(p, 0o600)
			case "writable":
				os.WriteFile(p, data, 0o644)
				os.Chmod(p, 0o666)
			case "trailing":
				os.WriteFile(p, append(data, ']'), 0o644)
			}
			if _, err := LoadStore(dir); err == nil {
				t.Fatal("unsafe file accepted")
			}
			if err := UpdateStore(dir, "add", Peer{Name: "lab", Fingerprint: strings.Repeat("ab", 32)}); err == nil {
				t.Fatal("unsafe file overwritten")
			}
		})
	}
}
