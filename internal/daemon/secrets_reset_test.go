package daemon

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/helperipc"
)

// A store that Secure Boot changes locked can be listed, says so, and can only be
// left by a reset that root asks for.
func TestLockedStoreIsShownAndReset(t *testing.T) {
	d, dir, tp := sealedDaemon(t)
	if err := d.setSecret(1005, "gh", "token-one"); err != nil {
		t.Fatal(err)
	}
	if err := d.setSecret(1000, "other", "token-two"); err != nil {
		t.Fatal(err)
	}

	// The next boot: PCR 7 changed.
	tp.locked = true
	d2 := secretDaemon(t, dir)
	if err := d2.Secrets.EnableSeal(tp); !errors.Is(err, ErrSealLocked) {
		t.Fatalf("EnableSeal = %v, want ErrSealLocked", err)
	}
	resp := d2.typedSecretOperation(1005, helperipc.Request{Op: helperipc.OpSecretListTyped})
	if resp.Error != "" || !resp.SecretsLocked || len(resp.TypedSecrets) != 1 || !resp.TypedSecrets[0].Locked || !resp.TypedSecrets[0].Sealed {
		t.Fatalf("locked listing: %+v", resp)
	}
	if err := d2.setSecret(1005, "new", "v"); !errors.Is(err, ErrSealLocked) || !strings.Contains(err.Error(), "scuro secret reset") {
		t.Fatalf("a locked store took a new secret, or gave no way out: %v", err)
	}

	// Only root may start over.
	if r := d2.resetSecrets(1005, helperipc.Request{Op: helperipc.OpSecretReset}); r.Error == "" {
		t.Fatal("a user reset the store")
	}
	if r := d2.resetSecrets(0, helperipc.Request{Op: helperipc.OpSecretReset, Name: "gh"}); r.Error == "" {
		t.Fatal("a reset with extra fields was accepted")
	}
	// A TPM that still cannot unseal does not matter: the new key is a new seal.
	tp.locked = false
	d2.ResetSecrets = func() (int, error) { return d2.Secrets.Reset(tp) }
	r := d2.resetSecrets(0, helperipc.Request{Op: helperipc.OpSecretReset})
	if r.Error != "" || r.SecretsReset == nil || r.SecretsReset.Removed != 2 || !r.SecretsReset.Sealed {
		t.Fatalf("reset: %+v", r)
	}
	if d2.Secrets.Locked() {
		t.Fatal("the store is still locked after a reset")
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".json") {
			t.Errorf("%s survived the reset", e.Name())
		}
	}
	if _, err := os.Stat(filepath.Join(dir, storeKeyFile)); err != nil {
		t.Fatalf("no new store key: %v", err)
	}
	if err := d2.setSecret(1005, "gh", "fresh"); err != nil {
		t.Fatalf("a new secret after the reset: %v", err)
	}
	if v, err := d2.Secrets.Get("gh", 1005); err != nil || v != "fresh" {
		t.Fatalf("get: %q %v", v, err)
	}
}

func TestResetWithoutTPMStartsAPlainStore(t *testing.T) {
	d := secretDaemon(t, filepath.Join(t.TempDir(), "secrets"))
	if err := d.setSecret(1005, "gh", "v"); err != nil {
		t.Fatal(err)
	}
	r := d.resetSecrets(0, helperipc.Request{Op: helperipc.OpSecretReset})
	if r.Error != "" || r.SecretsReset == nil || r.SecretsReset.Removed != 1 || r.SecretsReset.Sealed {
		t.Fatalf("reset: %+v", r)
	}
}

// One user cannot fill the store for everyone.
func TestSecretsPerOwnerLimit(t *testing.T) {
	d := secretDaemon(t, filepath.Join(t.TempDir(), "secrets"))
	for i := 0; i < MaxSecretsPerOwner; i++ {
		if err := d.setSecret(1005, fmt.Sprintf("s%d", i), "v"); err != nil {
			t.Fatalf("secret %d: %v", i, err)
		}
	}
	if err := d.setSecret(1005, "one-more", "v"); err == nil || !strings.Contains(err.Error(), "this user already has") {
		t.Fatalf("the 65th secret of one user: %v", err)
	}
	if err := d.setSecret(1000, "mine", "v"); err != nil {
		t.Fatalf("another user could not set a secret: %v", err)
	}
	// Changing an existing secret is not a new one.
	if err := d.setSecret(1005, "s0", "v2"); err != nil {
		t.Fatalf("replace: %v", err)
	}
}

// A TPM that cannot give the new key back stops the reset before anything is
// removed. The old store stays as it was, and the answer says nothing was lost.
func TestResetKeepsTheStoreWhenTheNewKeyFails(t *testing.T) {
	d, dir, tp := sealedDaemon(t)
	if err := d.setSecret(1005, "gh", "token-one"); err != nil {
		t.Fatal(err)
	}
	tp.badRoundTrip = true
	d.ResetSecrets = func() (int, error) { return d.Secrets.Reset(tp) }
	r := d.resetSecrets(0, helperipc.Request{Op: helperipc.OpSecretReset})
	if r.Error == "" || !strings.Contains(r.Error, "no secret was removed") {
		t.Fatalf("reset with a failing TPM: %+v", r)
	}
	if _, err := os.Stat(filepath.Join(dir, "gh.json")); err != nil {
		t.Fatalf("the secret was removed by a reset that failed: %v", err)
	}
	if v, err := d.Secrets.Get("gh", 1005); err != nil || v != "token-one" {
		t.Fatalf("the old store no longer works: %q %v", v, err)
	}
}

// A reset refuses an unexpected entry before it touches any secret records.
func TestResetWithUnexpectedEntryPreservesCredentials(t *testing.T) {
	d, dir, tp := sealedDaemon(t)
	if err := d.setSecret(1005, "gh", "token-one"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "unrecognized"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Secrets.Reset(tp); err == nil {
		t.Fatal("reset accepted an unexpected directory")
	}
	reopened := secretDaemon(t, dir)
	if err := reopened.Secrets.EnableSeal(tp); err != nil {
		t.Fatal(err)
	}
	if v, err := reopened.Secrets.Get("gh", 1005); err != nil || v != "token-one" {
		t.Fatalf("the original store no longer works: %q %v", v, err)
	}
}

func TestLockedStoreRefusesPlainCredentialReads(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "secrets")
	d := secretDaemon(t, dir)
	if err := d.setSecret(1005, "plain", "fixture"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, storeKeyFile), []byte("sealed-store-fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	d = secretDaemon(t, dir)
	if err := d.Secrets.EnableSeal(nil); !errors.Is(err, ErrSealLocked) {
		t.Fatalf("opening store: %v", err)
	}
	if _, err := d.Secrets.Get("plain", 1005); !errors.Is(err, ErrSealLocked) {
		t.Fatalf("reading a locked store: %v", err)
	}
}
