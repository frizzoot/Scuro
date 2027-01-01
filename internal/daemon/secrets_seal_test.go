package daemon

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

// fakeTPM seals by wrapping the secret with a marker; Unseal fails while
// locked, as a TPM does when PCR 7 has changed.
type fakeTPM struct {
	locked       bool
	sealCalls    int
	badRoundTrip bool
}

func (f *fakeTPM) Seal(pcr int, secret []byte) ([]byte, error) {
	f.sealCalls++
	if pcr != HostSealPCR {
		return nil, errors.New("wrong PCR")
	}
	return append([]byte("SEALED:"), secret...), nil
}

func (f *fakeTPM) Unseal(pcr int, blob []byte) ([]byte, error) {
	if f.locked {
		return nil, errors.New("tpm: PCR does not match")
	}
	if f.badRoundTrip {
		return []byte("something else entirely, 32 bytes"), nil
	}
	rest, ok := bytes.CutPrefix(blob, []byte("SEALED:"))
	if !ok || pcr != HostSealPCR {
		return nil, errors.New("not ours")
	}
	return append([]byte(nil), rest...), nil
}

func sealedDaemon(t *testing.T) (*Daemon, string, *fakeTPM) {
	dir := filepath.Join(t.TempDir(), "secrets")
	d := secretDaemon(t, dir)
	tp := &fakeTPM{}
	if err := d.Secrets.EnableSeal(tp); err != nil {
		t.Fatal(err)
	}
	return d, dir, tp
}

func TestSealedSecretsNeverTouchTheDiskInPlainText(t *testing.T) {
	d, dir, _ := sealedDaemon(t)
	if err := d.setSecret(1005, "gh", "super-secret-token-value"); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"gh.json", storeKeyFile} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte("super-secret-token-value")) {
			t.Errorf("%s holds the secret in plain text", f)
		}
		if fi, _ := os.Stat(filepath.Join(dir, f)); fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %v", f, fi.Mode())
		}
	}
	if v, err := d.Secrets.Get("gh", 1005); err != nil || v != "super-secret-token-value" {
		t.Errorf("get: %q %v", v, err)
	}
	l, _, _ := d.listTypedSecrets(1005)
	if len(l) != 1 || !l[0].Sealed || l[0].Bytes != len("super-secret-token-value") {
		t.Errorf("list %+v", l)
	}
	// A second run of the daemon opens the same store with the same TPM.
	d2 := secretDaemon(t, dir)
	if err := d2.Secrets.EnableSeal(&fakeTPM{}); err != nil {
		t.Fatal(err)
	}
	if v, err := d2.Secrets.Get("gh", 1005); err != nil || v != "super-secret-token-value" {
		t.Errorf("after restart: %q %v", v, err)
	}
}

func TestSealingMigratesPlainFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "secrets")
	d := secretDaemon(t, dir)
	d.setSecret(1005, "old", "plain-value-1")
	if b, _ := os.ReadFile(filepath.Join(dir, "old.json")); !bytes.Contains(b, []byte("plain-value-1")) {
		t.Fatal("test bug: not plain before sealing")
	}
	if err := d.Secrets.EnableSeal(&fakeTPM{}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "old.json")); bytes.Contains(b, []byte("plain-value-1")) {
		t.Error("the plain file was not rewritten sealed")
	}
	if v, err := d.Secrets.Get("old", 1005); err != nil || v != "plain-value-1" {
		t.Errorf("%q %v", v, err)
	}
	l, _, _ := d.listTypedSecrets(1005)
	if len(l) != 1 || !l[0].Sealed || l[0].OwnerUID != 1005 {
		t.Errorf("%+v", l)
	}
}

func TestSealedStoreLockedFailsClosed(t *testing.T) {
	d, dir, _ := sealedDaemon(t)
	d.setSecret(1005, "gh", "tok")
	// Next boot: PCR 7 changed.
	d2 := secretDaemon(t, dir)
	err := d2.Secrets.EnableSeal(&fakeTPM{locked: true})
	if !errors.Is(err, ErrSealLocked) {
		t.Fatalf("want ErrSealLocked, got %v", err)
	}
	if _, err := d2.Secrets.Get("gh", 1005); err == nil {
		t.Error("a locked secret was readable")
	}
	if err := d2.setSecret(1005, "new", "v"); err == nil {
		t.Error("a new secret was accepted into a locked store (it would be written plain or orphan the sealed ones)")
	}
	if err := d2.setSecret(1005, "gh", "v"); err == nil {
		t.Error("a locked secret was replaced")
	}
	if _, err := os.Stat(filepath.Join(dir, "new.json")); err == nil {
		t.Error("a plain file appeared next to the sealed store")
	}
	// Still listed and removable by the owner, not by others.
	if l, _, _ := d2.listTypedSecrets(1005); len(l) != 1 || !l[0].Sealed {
		t.Errorf("list %+v", l)
	}
	if err := d2.removeSecret(1000, "gh"); err == nil {
		t.Error("another user removed a locked secret")
	}
	if err := d2.removeSecret(1005, "gh"); err != nil {
		t.Error(err)
	}
	// A VM that names it does not start.
	d2.setSecret(0, "x", "y")
	p := &policy.Policy{Network: policy.Network{Secrets: []policy.SecretRule{{Name: "gh"}}}}
	if err := d2.checkSecrets(1005, p); err == nil {
		t.Error("start check passed")
	}
	// No TPM at all next time, with a sealed store on disk, is the same.
	d3 := secretDaemon(t, dir)
	d3.Secrets.EnableSeal(&fakeTPM{}) // reopen with a working TPM to get the key file consistent
	d4 := secretDaemon(t, dir)
	if err := d4.Secrets.EnableSeal(nil); !errors.Is(err, ErrSealLocked) {
		t.Errorf("sealed store without a TPM: %v", err)
	}
}

func TestNoTPMStaysPlain(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "secrets")
	d := secretDaemon(t, dir)
	if err := d.Secrets.EnableSeal(nil); !errors.Is(err, ErrNoSealer) {
		t.Fatalf("got %v", err)
	}
	if err := d.setSecret(1005, "k", "v"); err != nil {
		t.Fatal(err)
	}
	if l, _, _ := d.listTypedSecrets(1005); len(l) != 1 || l[0].Sealed {
		t.Errorf("%+v", l)
	}
	if _, err := os.Stat(filepath.Join(dir, storeKeyFile)); err == nil {
		t.Error("a store key was made without a TPM")
	}
}

func TestSealRefusesKeyTheTPMCannotReturn(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "secrets")
	d := secretDaemon(t, dir)
	if err := d.Secrets.EnableSeal(&fakeTPM{badRoundTrip: true}); err == nil {
		t.Fatal("a key the TPM cannot give back was used")
	}
	if _, err := os.Stat(filepath.Join(dir, storeKeyFile)); err == nil {
		t.Error("an unusable store key was written")
	}
	if d.Secrets.Sealed() {
		t.Error("sealing on after a failed self-test")
	}
}

func TestSealedFilesAreBoundToNameAndOwner(t *testing.T) {
	d, dir, _ := sealedDaemon(t)
	d.setSecret(1005, "a", "value-a")
	d.setSecret(1005, "b", "value-b")
	a, _ := os.ReadFile(filepath.Join(dir, "a.json"))
	// Copy a's ciphertext under b's name: must not open.
	forged := strings.Replace(string(a), `"name":"a"`, `"name":"b"`, 1)
	os.WriteFile(filepath.Join(dir, "b.json"), []byte(forged), 0o600)
	if _, err := d.Secrets.Get("b", 1005); err == nil {
		t.Error("a sealed file copied under another name opened")
	}
	// Same ciphertext, different owner.
	forged = strings.Replace(string(a), `"owner":1005`, `"owner":1000`, 1)
	os.WriteFile(filepath.Join(dir, "a.json"), []byte(forged), 0o600)
	if _, err := d.Secrets.Get("a", 1000); err == nil {
		t.Error("a sealed file with a changed owner opened")
	}
	// Tampering is detected.
	os.WriteFile(filepath.Join(dir, "a.json"), []byte(strings.Replace(string(a), `"sealed":"`, `"sealed":"AAAA`, 1)), 0o600)
	if _, err := d.Secrets.Get("a", 1005); err == nil {
		t.Error("a tampered sealed file opened")
	}
}

func TestInspectLabel(t *testing.T) {
	ro := &policy.Policy{Network: policy.Network{Egress: []policy.EgressRule{{Host: "*", Access: policy.AccessReadOnly}}}}
	sw := &policy.Policy{Network: policy.Network{Secrets: []policy.SecretRule{{Name: "x"}}}}
	both := &policy.Policy{Network: policy.Network{Egress: ro.Network.Egress, Secrets: sw.Network.Secrets}}
	none := &policy.Policy{Network: policy.Network{Egress: []policy.EgressRule{{Host: "a.example.com"}}}}
	for _, c := range []struct {
		p    *policy.Policy
		off  bool
		want string
	}{
		{none, false, ""}, {none, true, ""},
		{ro, false, helperipc.InspectReadOnly}, {sw, false, helperipc.InspectSwap}, {both, false, helperipc.InspectBoth},
		{ro, true, helperipc.InspectOff}, {sw, true, helperipc.InspectOff},
	} {
		if got := inspectLabel(c.p, c.off); got != c.want {
			t.Errorf("%+v off=%v: %q, want %q", c.p.Network, c.off, got, c.want)
		}
	}
}

func TestStoreRefusesFilesItDidNotWrite(t *testing.T) {
	for name, change := range map[string]func(path string) error{
		"a link": func(p string) error {
			if err := os.Rename(p, p+".real"); err != nil {
				return err
			}
			return os.Symlink(p+".real", p)
		},
		"a pipe":               func(p string) error { return errors.Join(os.Remove(p), syscall.Mkfifo(p, 0o600)) },
		"readable by others":   func(p string) error { return os.Chmod(p, 0o644) },
		"a file of other user": func(p string) error { return os.Chown(p, 1234, -1) },
	} {
		if os.Geteuid() != 0 && strings.Contains(name, "other user") {
			continue
		}
		d, dir, _ := sealedDaemon(t)
		if err := d.setSecret(1005, "gh", "tok"); err != nil {
			t.Fatal(err)
		}
		if err := change(filepath.Join(dir, "gh.json")); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Secrets.Get("gh", 1005); err == nil {
			t.Errorf("%s: read as a secret", name)
		}
		if err := change(filepath.Join(dir, storeKeyFile)); err != nil {
			t.Fatal(err)
		}
		next := secretDaemon(t, dir)
		if err := next.Secrets.EnableSeal(&fakeTPM{}); !errors.Is(err, ErrSealLocked) || next.Secrets.Sealed() || !next.Secrets.Locked() {
			t.Errorf("%s: read as the store key: %v", name, err)
		}
		if err := next.setSecret(1005, "new", "tok"); err == nil {
			t.Errorf("%s: a plain secret was written next to the sealed ones", name)
		}
	}
}

func TestStoreKeyOfTheWrongSizeLocksTheStore(t *testing.T) {
	_, dir, _ := sealedDaemon(t)
	if err := os.WriteFile(filepath.Join(dir, storeKeyFile), []byte("SEALED:short"), 0o600); err != nil {
		t.Fatal(err)
	}
	next := secretDaemon(t, dir)
	err := next.Secrets.EnableSeal(&fakeTPM{})
	if !errors.Is(err, ErrSealLocked) || !strings.Contains(err.Error(), "wrong size") || !next.Secrets.Locked() {
		t.Fatalf("%v", err)
	}
}

func TestSecretsWithoutOwners(t *testing.T) {
	d, _, _ := sealedDaemon(t)
	if err := d.setSecret(1005, "gh", "tok"); err != nil {
		t.Fatal(err)
	}
	p := &policy.Policy{Network: policy.Network{Secrets: []policy.SecretRule{{Name: "gh"}}}}
	for _, off := range []bool{false, true} {
		d.NoOwners, d.Secrets.NoOwners = off, off
		// A VM that is allowed to start with a secret can also use it.
		started := d.checkSecrets(1000, p) == nil
		_, err := d.Secrets.ResolveHeader("gh", 1000, "")
		if started != off || (err == nil) != off {
			t.Errorf("owners off %v: started %v, use: %v", off, started, err)
		}
	}
}
