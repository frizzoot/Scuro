package vaultbackup

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// This public fixture freezes the recovery encoding across Go toolchain changes.
func TestRecoveryV1Fixture(t *testing.T) {
	b, err := os.ReadFile("testdata/recovery-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Identity, Recipient, Fingerprint, Vault, Plaintext string
		Digest                                             string `json:"disk_sha256"`
		Unlock                                             []byte
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	id, err := parseIdentity([]byte(f.Identity))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := parseRecipient(f.Recipient)
	if err != nil || recipientFingerprint(pub) != f.Fingerprint {
		t.Fatal("fixture recipient does not match its fingerprint", err)
	}
	m := Manifest{Name: f.Vault, DiskSHA256: f.Digest, RecipientFingerprint: f.Fingerprint}
	plain, err := openRecovery(m, id, f.Unlock)
	if err != nil || string(plain) != f.Plaintext {
		t.Fatal("previously written recovery package could not be opened", err)
	}
	m.RecipientFingerprint = strings.Repeat("0", 32)
	if _, err := openRecovery(m, id, f.Unlock); err == nil || !strings.Contains(err.Error(), m.RecipientFingerprint) {
		t.Fatal("mismatched identity fingerprint was not reported", err)
	}
}

func TestRecoveryFingerprintHasOneForm(t *testing.T) {
	b, err := os.ReadFile("testdata/recovery-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Identity string
		Unlock   []byte
	}
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	id, err := parseIdentity([]byte(f.Identity))
	if err != nil {
		t.Fatal(err)
	}
	for _, fp := range []string{"", "0", strings.Repeat("A", 32), strings.Repeat("g", 32), strings.Repeat("0", 31) + "\n"} {
		m := Manifest{Name: "a", DiskSHA256: strings.Repeat("0", 64), RecipientFingerprint: fp}
		if _, err := openRecovery(m, id, f.Unlock); err == nil || !strings.Contains(err.Error(), "invalid fingerprint") {
			t.Errorf("fingerprint %q: %v", fp, err)
		}
	}
}
