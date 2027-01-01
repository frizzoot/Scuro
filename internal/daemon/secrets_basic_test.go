package daemon

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"scuro/internal/credential"
	"scuro/internal/policy"
)

func TestUsernamePasswordSealedOwnershipRotationAndExplicitUse(t *testing.T) {
	d, dir, _ := sealedDaemon(t)
	p, _ := credential.NewUsernamePassword("DUMMY-USERNAME", "DUMMY-PASSWORD")
	if err := d.setTypedSecret(1005, "login", p, 0); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "login.json"))
	if bytes.Contains(data, []byte("DUMMY")) || bytes.Contains(data, []byte("payload")) {
		t.Fatal("pair reached disk as plaintext")
	}
	rows, _, _ := d.listTypedSecrets(1005)
	meta, _ := json.Marshal(rows)
	if bytes.Contains(meta, []byte("DUMMY")) || len(rows) != 1 || len(rows[0].Fields) != 2 || rows[0].Bytes != p.Bytes() {
		t.Fatal("pair metadata contains values or incorrect shape")
	}
	if _, err := d.Secrets.ResolveHeader("login", 1005, ""); err == nil {
		t.Fatal("pair satisfied an untyped scalar binding")
	}
	if _, err := d.Secrets.ResolveBasic("login", 1000); err == nil {
		t.Fatal("cross-owner Basic use")
	}
	d2 := secretDaemon(t, dir)
	if err := d2.Secrets.EnableSeal(&fakeTPM{}); err != nil {
		t.Fatal(err)
	}
	auth, err := d2.Secrets.ResolveBasic("login", 1005)
	if err != nil || auth.Username != p.Fields.Username || auth.Password != p.Fields.Password {
		t.Fatal("sealed restart lost fields")
	}
	p.Fields.Password = "DUMMY-ROTATED"
	if err := d2.setTypedSecret(0, "login", p, 1); err != nil {
		t.Fatal(err)
	}
	if err := d2.setTypedSecret(1005, "login", p, 1); err == nil {
		t.Fatal("stale pair rotation succeeded")
	}
	rows, _, _ = d2.listTypedSecrets(1005)
	if rows[0].Revision != 2 || rows[0].OwnerUID != 1005 {
		t.Fatal("pair rotation lost owner/version")
	}
	if err := d2.setSecret(1005, "login", "DUMMY-RAW"); err == nil {
		t.Fatal("a General value overwrote a Login")
	}
	pol := &policy.Policy{Network: policy.Network{Secrets: []policy.SecretRule{{Name: "login", Type: credential.UsernamePassword}}}}
	if err := d2.checkSecrets(1005, pol); err != nil {
		t.Fatal(err)
	}
	pol.Network.Secrets[0].Type = ""
	if err := d2.checkSecrets(1005, pol); err == nil {
		t.Fatal("missing Basic declaration admitted")
	}
	data, _ = os.ReadFile(filepath.Join(dir, "login.json"))
	var envelope storedSecret
	if err := json.Unmarshal(data, &envelope); err != nil {
		t.Fatal(err)
	}
	envelope.Bytes--
	forged, _ := json.Marshal(envelope)
	os.WriteFile(filepath.Join(dir, "login.json"), forged, 0600)
	if _, err := d2.Secrets.ResolveBasic("login", 1005); err == nil {
		t.Fatal("damaged pair resolved")
	}
	os.WriteFile(filepath.Join(dir, "login.json"), data, 0600)
	locked := secretDaemon(t, dir)
	if err := locked.Secrets.EnableSeal(&fakeTPM{locked: true}); err == nil {
		t.Fatal("locked TPM opened")
	}
	rows, _, err = locked.listTypedSecrets(1005)
	if err != nil || len(rows) != 1 || rows[0].Fields[0] != "username" {
		t.Fatal("locked Login metadata unavailable")
	}
	if _, err := locked.Secrets.ResolveBasic("login", 1005); err == nil {
		t.Fatal("locked Login resolved")
	}
	if err := locked.setTypedSecret(1005, "new-login", p, 0); err == nil {
		t.Fatal("locked store wrote a Login")
	}
}
