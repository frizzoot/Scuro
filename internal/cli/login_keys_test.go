package cli

import (
	"os"
	"path/filepath"
	"testing"

	"scuro/internal/app"
)

const (
	testKeyA = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl a@host"
	testKeyB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDwZ3nZ0Kk3m0x7m0m2uQe1m4k0pP5d8x3m0m2uQe1m4 b@host"
)

func TestLoginKeysIncludeSetupIdentity(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	ssh := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(ssh, 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(ssh, "id_ed25519.pub"), []byte(testKeyA+"\n"), 0o644)
	os.WriteFile(filepath.Join(ssh, "scuro-box.pub"), []byte(testKeyB+"\n"), 0o644)
	cfg := sshConfigBlockFor("/usr/local/bin/scuro", true, "scuro", filepath.Join(ssh, "scuro-box"))
	os.WriteFile(filepath.Join(ssh, "config"), []byte(cfg+"Host *\n  StrictHostKeyChecking yes\n"), 0o600)
	got := app.LoginKeys()
	if len(got) != 2 {
		t.Fatalf("keys: %v", got)
	}
	if app.SetupIdentity(home) != filepath.Join(ssh, "scuro-box") {
		t.Fatalf("identity %q", app.SetupIdentity(home))
	}
}
