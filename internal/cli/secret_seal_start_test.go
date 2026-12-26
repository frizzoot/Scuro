package cli

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"scuro/internal/daemon"
)

// A locked store does not stop a daemon that requires sealing: nothing is
// written plain, and scuro secret reset needs the daemon to answer.
func TestLockedStoreDoesNotStopAStrictDaemon(t *testing.T) {
	if _, err := os.Stat(hostTPMDevice); err == nil {
		t.Skip("this host has a TPM: the store key below would be tried against it")
	}
	dir := filepath.Join(t.TempDir(), "secrets")
	s, err := daemon.OpenSecrets(dir)
	if err != nil {
		t.Fatal(err)
	}
	// A sealed store from an earlier boot, that no TPM here can open.
	if err := os.WriteFile(filepath.Join(dir, "store.key"), []byte("sealed elsewhere"), 0o600); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if rc := sealSecrets(s, dir, true, false, log); rc != 0 {
		t.Fatalf("a locked store stopped the daemon: exit %d", rc)
	}
	if !s.Locked() {
		t.Fatal("the store is not shown as locked")
	}
	// Without a store and without a TPM, a strict daemon still refuses to start plain.
	plain := filepath.Join(t.TempDir(), "secrets")
	p, err := daemon.OpenSecrets(plain)
	if err != nil {
		t.Fatal(err)
	}
	if rc := sealSecrets(p, plain, true, false, log); rc != 1 {
		t.Fatalf("a strict daemon started with a plain store: exit %d", rc)
	}
}
