package daemon

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"scuro/internal/credential"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/proto"
)

func typedPayload(t *testing.T, kind credential.Kind, value string) credential.Record {
	t.Helper()
	p, err := credential.NewScalar(kind, value)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTypedSecretsOwnershipAndRevision(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "secrets")
	d := secretDaemon(t, dir)
	p := typedPayload(t, credential.APIKey, "DUMMY-FIRST")
	if err := d.setTypedSecret(1005, "typed", p, 0); err != nil {
		t.Fatal(err)
	}
	for _, attempt := range []func() error{
		func() error { return d.setTypedSecret(1000, "typed", p, 0) },
		func() error { return d.setSecret(1005, "typed", "legacy-write") },
		func() error {
			return d.setTypedSecret(1005, "typed", typedPayload(t, credential.Opaque, "wrong-type"), 0)
		},
		func() error { return d.setTypedSecret(1005, "typed", p, 2) },
	} {
		if attempt() == nil {
			t.Fatal("unauthorized/stale/downgrade write succeeded")
		}
	}
	if _, err := d.Secrets.ResolveHeader("typed", 1000, credential.APIKey); err == nil {
		t.Fatal("cross-owner resolve succeeded")
	}
	if _, err := d.Secrets.ResolveHeader("typed", 1005, credential.Opaque); err == nil {
		t.Fatal("wrong type resolved")
	}
	p.Fields.Value = "DUMMY-SECOND"
	if err := d.setTypedSecret(0, "typed", p, 1); err != nil {
		t.Fatal(err)
	}
	list, _, err := d.listTypedSecrets(1005)
	if err != nil || len(list) != 1 || list[0].Revision != 2 || list[0].OwnerUID != 1005 {
		t.Fatal("metadata lost owner/revision", list, err)
	}
	other, _, _ := d.listTypedSecrets(1000)
	if len(other) != 0 {
		t.Fatal("cross-owner metadata exposed")
	}
	encoded, _ := json.Marshal(list)
	if bytes.Contains(encoded, []byte("DUMMY")) {
		t.Fatal("metadata disclosed payload")
	}
	v, err := d.Secrets.Get("typed", 1005)
	if err != nil || v != p.Fields.Value {
		t.Fatal("scalar binding no longer resolves typed API key")
	}
	// A file from the first, untyped format is refused, not guessed at.
	oldFile := []byte(`{"name":"old","owner":1005,"value":"DUMMY-OLD","set":1700000000}`)
	if err := os.WriteFile(filepath.Join(dir, "old.json"), oldFile, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Secrets.Get("old", 1005); err == nil {
		t.Fatal("untyped secret file was read")
	}
	if rows, _, err := d.listTypedSecrets(1005); err != nil || len(rows) != 1 || rows[0].Name != "typed" {
		t.Fatal("an untyped file reached the list", rows, err)
	}
	// Root removes it; the name can then be set again as a typed secret.
	if err := d.removeSecret(0, "old"); err != nil {
		t.Fatal(err)
	}
	if err := d.setSecret(1005, "old", "DUMMY-NEW"); err != nil {
		t.Fatal(err)
	}
	if v, err := d.Secrets.Get("old", 1005); err != nil || v != "DUMMY-NEW" {
		t.Fatal("set after removal failed", err)
	}
}

func TestTypedSealingMetadataTamperAndLockedStore(t *testing.T) {
	d, dir, _ := sealedDaemon(t)
	value := strings.Repeat("<", credential.MaxScalarBytes)
	p := typedPayload(t, credential.APIKey, value)
	if err := d.setTypedSecret(1005, "key", p, 0); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "key.json")
	original, _ := os.ReadFile(path)
	if bytes.Contains(original, []byte("payload")) || bytes.Contains(original, []byte(`"value"`)) {
		t.Fatal("typed plaintext reached sealed file")
	}
	d2 := secretDaemon(t, dir)
	if err := d2.Secrets.EnableSeal(&fakeTPM{}); err != nil {
		t.Fatal(err)
	}
	if got, err := d2.Secrets.ResolveHeader("key", 1005, credential.APIKey); err != nil || got != value {
		t.Fatal("sealed typed restart failed", err)
	}
	for _, change := range []func(*storedSecret){
		func(v *storedSecret) { v.Type = credential.Opaque },
		func(v *storedSecret) { v.Owner = 1000 },
		func(v *storedSecret) { v.Revision++ },
		func(v *storedSecret) { v.Bytes-- },
		func(v *storedSecret) { v.Set++ },
		func(v *storedSecret) { v.Version = 0 },
	} {
		var v storedSecret
		if err := json.Unmarshal(original, &v); err != nil {
			t.Fatal(err)
		}
		change(&v)
		forged, _ := json.Marshal(v)
		os.WriteFile(path, forged, 0o600)
		if _, err := d2.Secrets.Get("key", 0); err == nil {
			t.Fatal("tampered envelope resolved")
		}
	}
	os.WriteFile(path, original, 0o600)
	locked := secretDaemon(t, dir)
	if err := locked.Secrets.EnableSeal(&fakeTPM{locked: true}); err == nil {
		t.Fatal("fake locked TPM opened")
	}
	list, _, err := locked.listTypedSecrets(1005)
	if err != nil || len(list) != 1 || !list[0].Sealed || list[0].Type != credential.APIKey || list[0].Bytes != len(value) {
		t.Fatal("locked metadata unavailable", err)
	}
	if err := locked.setTypedSecret(1005, "new", p, 0); err == nil {
		t.Fatal("locked store wrote a plaintext typed record")
	}
	if _, err := os.Stat(filepath.Join(dir, "new.json")); !os.IsNotExist(err) {
		t.Fatal("new file left in locked store")
	}
	if err := locked.setTypedSecret(1005, "key", p, 0); err == nil {
		t.Fatal("locked typed record replaced")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(original, after) {
		t.Fatal("failed operation changed sealed record")
	}
}

func TestTypedRequestGuards(t *testing.T) {
	d, _, _ := sealedDaemon(t)
	p := typedPayload(t, credential.APIKey, "DUMMY-NEW")
	req := helperipc.Request{Op: helperipc.OpSecretSetTyped, Name: "new", Credential: &p, Owner: 0, Image: "unrelated"}
	if d.DoAs(1005, req).Error == "" {
		t.Fatal("unused typed request fields accepted")
	}
	req.Image = ""
	if r := d.DoAs(1005, req); r.Error != "" {
		t.Fatal(r.Error)
	}
	if r := d.DoAs(1000, req); r.Error == "" {
		t.Fatal("request caller could replace another owner's secret")
	}
	policy := &policy.Policy{Network: policy.Network{Secrets: []policy.SecretRule{{Name: "new", Type: credential.Opaque}}}}
	if err := d.checkSecrets(1005, policy); err == nil {
		t.Fatal("wrong type admitted before VM provisioning")
	}
	policy.Network.Secrets[0].Type = credential.APIKey
	if err := d.checkSecrets(1005, policy); err != nil {
		t.Fatal(err)
	}
}

func TestTypedRotationCompareAndSwap(t *testing.T) {
	d := secretDaemon(t, "")
	if err := d.setTypedSecret(1005, "key", typedPayload(t, credential.APIKey, "initial"), 0); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for _, value := range []string{"one", "two"} {
		p := typedPayload(t, credential.APIKey, value)
		wg.Add(1)
		go func() { defer wg.Done(); results <- d.setTypedSecret(1005, "key", p, 1) }()
	}
	wg.Wait()
	close(results)
	passed := 0
	for err := range results {
		if err == nil {
			passed++
		}
	}
	if passed != 1 {
		t.Fatal("CAS allowed more or less than one update")
	}
	list, _, _ := d.listTypedSecrets(1005)
	if len(list) != 1 || list[0].Revision != 2 {
		t.Fatal("incorrect committed revision")
	}
}

func TestTypedEnvelopeRefusesAmbiguityWithoutOverwriting(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "secrets")
	d := secretDaemon(t, dir)
	p := typedPayload(t, credential.APIKey, "DUMMY-RETAIN")
	if err := d.setTypedSecret(1005, "key", p, 0); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "key.json")
	before, _ := os.ReadFile(path)
	for _, data := range []string{
		string(before) + `{}`,
		strings.Replace(string(before), `"revision":1`, `"revision":1,"revision":2`, 1),
		strings.Replace(string(before), `"version":2`, `"Version":2`, 1),
		strings.Replace(string(before), `"version":2`, `"version":99`, 1),
		strings.Replace(string(before), `"payload":`, `"value":"DUMMY-INJECT","payload":`, 1),
		strings.Repeat(" ", maxStoredSecretBytes+1),
	} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Secrets.Get("key", 1005); err == nil || strings.Contains(err.Error(), "DUMMY") {
			t.Fatal("ambiguous record accepted/disclosed input")
		}
		if err := d.setTypedSecret(1005, "key", p, 0); err == nil {
			t.Fatal("damaged/unsupported record overwritten")
		}
		after, _ := os.ReadFile(path)
		if string(after) != data {
			t.Fatal("refused read/write changed uncertain file")
		}
	}
}

func TestFailedRotationPreservesCiphertext(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("permission refusal requires an unprivileged test process")
	}
	d, dir, _ := sealedDaemon(t)
	if err := d.setSecret(1005, "key", "DUMMY-RETAIN"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "key.json")
	before, _ := os.ReadFile(path)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	if err := d.setSecret(1005, "key", "DUMMY-CHANGED"); err == nil {
		t.Fatal("rotation in an unwritable store succeeded")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("failed rotation changed the stored secret")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := d.setSecret(1005, "key", "DUMMY-CHANGED"); err != nil {
		t.Fatal(err)
	}
	if value, err := d.Secrets.Get("key", 1005); err != nil || value != "DUMMY-CHANGED" {
		t.Fatal("retry did not store the new value")
	}
}

func TestTypedSecretRPCUsesKernelPeerIdentity(t *testing.T) {
	d := secretDaemon(t, "")
	d.Users = &Users{Fixed: map[int]bool{os.Getuid(): true}}
	p := typedPayload(t, credential.APIKey, "DUMMY-PEER")
	client, server := unixPair(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		uid, err := helperipc.PeerUID(server)
		if err != nil {
			t.Error(err)
			server.Close()
			return
		}
		d.handle(server, uid, func() (func(), bool) { return func() {}, true })
	}()
	req := helperipc.Request{Op: helperipc.OpSecretSetTyped, Name: "peer", Credential: &p}
	if err := proto.WriteMax(client, TypeRequest, req, helperipc.MaxFrame); err != nil {
		t.Fatal(err)
	}
	var resp helperipc.Response
	if err := proto.ReadMax(client, TypeResponse, &resp, helperipc.MaxFrame); err != nil || resp.Error != "" {
		t.Fatal("typed IPC failed", err, resp.Error)
	}
	<-done
	list, _, err := d.listTypedSecrets(os.Getuid())
	if err != nil || len(list) != 1 || list[0].OwnerUID != os.Getuid() {
		t.Fatal("RPC did not record the actual caller owner")
	}
}
