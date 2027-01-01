package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/proto"
)

func secretDaemon(t *testing.T, dir string) *Daemon {
	s, err := OpenSecrets(dir)
	if err != nil {
		t.Fatal(err)
	}
	return &Daemon{Secrets: s, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), VMs: NewRegistry()}
}

func TestSecretsStore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "secrets")
	d := secretDaemon(t, dir)
	if err := d.setSecret(1005, "gh", "tok-1"); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(dir, "gh.json"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("file %v %v", fi, err)
	}
	if v, err := d.Secrets.Get("gh", 1005); err != nil || v != "tok-1" {
		t.Errorf("get: %q %v", v, err)
	}
	// Other users: no get, no replace, no remove, not listed.
	if _, err := d.Secrets.Get("gh", 1000); err == nil {
		t.Error("another user read the secret")
	}
	if err := d.setSecret(1000, "gh", "x"); err == nil {
		t.Error("another user replaced the secret")
	}
	if err := d.removeSecret(1000, "gh"); err == nil {
		t.Error("another user removed the secret")
	}
	if l, _, _ := d.listTypedSecrets(1000); len(l) != 0 {
		t.Errorf("another user sees %v", l)
	}
	// Owner rotates; root may too and keeps the owner.
	if err := d.setSecret(1005, "gh", "tok-2"); err != nil {
		t.Fatal(err)
	}
	if err := d.setSecret(0, "gh", "tok-3"); err != nil {
		t.Fatal(err)
	}
	if v, _ := d.Secrets.Get("gh", 1005); v != "tok-3" {
		t.Errorf("rotated value %q", v)
	}
	l, _, _ := d.listTypedSecrets(1005)
	if len(l) != 1 || l[0].Bytes != 5 || l[0].OwnerUID != 1005 {
		t.Errorf("list %+v", l)
	}
	if err := d.removeSecret(1005, "gh"); err != nil {
		t.Fatal(err)
	}
	if err := d.removeSecret(1005, "gh"); err == nil {
		t.Error("removed twice")
	}
}

func TestSecretValueRules(t *testing.T) {
	d := secretDaemon(t, "")
	for name, v := range map[string]string{"empty": "", "newline": "a\nb", "nul": "a\x00b", "long": strings.Repeat("a", MaxSecretBytes+1)} {
		if err := d.setSecret(1, "k", v); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := d.setSecret(1, "Bad Name", "v"); err == nil {
		t.Error("bad name accepted")
	}
	if err := d.setSecret(1, "k", "has spaces and = signs"); err != nil {
		t.Error(err)
	}
}

func TestSecretFilesAreStrict(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "secrets")
	d := secretDaemon(t, dir)
	os.WriteFile(filepath.Join(dir, "gh.json"), []byte(`{"name":"gh","owner":1,"value":"x","extra":1}`), 0o600)
	if _, err := d.Secrets.Get("gh", 1); err == nil {
		t.Error("a file with an unknown field was accepted")
	}
	os.WriteFile(filepath.Join(dir, "other.json"), []byte(`{"name":"gh","owner":1,"value":"x"}`), 0o600)
	if _, err := d.Secrets.Get("other", 1); err == nil {
		t.Error("a file for another name was accepted")
	}
}

func TestCheckSecretsAtStart(t *testing.T) {
	d := secretDaemon(t, "")
	p := &policy.Policy{Network: policy.Network{Secrets: []policy.SecretRule{{Name: "gh"}}}}
	if err := d.checkSecrets(1005, p); err == nil || !strings.Contains(err.Error(), "scuro secret set gh") {
		t.Errorf("missing secret: %v", err)
	}
	d.setSecret(1005, "gh", "v")
	if err := d.checkSecrets(1005, p); err != nil {
		t.Error(err)
	}
	if err := d.checkSecrets(1000, p); err == nil {
		t.Error("a VM of another user may use the secret")
	}
	if err := d.checkSecrets(0, p); err != nil {
		t.Error(err)
	}
	if err := d.checkSecrets(1005, &policy.Policy{}); err != nil {
		t.Error(err)
	}
}

func TestSecretListShowsUsers(t *testing.T) {
	d := secretDaemon(t, filepath.Join(t.TempDir(), "secrets"))
	d.Saved, _ = OpenSaved("", d.Log)
	if err := d.setSecret(1005, "gh", "tok"); err != nil {
		t.Fatal(err)
	}
	if err := d.setSecret(1005, "unused", "tok"); err != nil {
		t.Fatal(err)
	}
	withSecret := strings.Replace(pol, `"network":{}`, `"network":{"egress":[{"host":"api.example.com","ports":[443],"access":"full"}],"secrets":[{"name":"gh","env":"GH","hosts":["api.example.com"],"header":"Authorization"}]}`, 1)
	if _, err := policy.Parse([]byte(withSecret)); err != nil {
		t.Fatal(err)
	}
	// A saved VM of the owner uses it.
	if err := d.Saved.Put(SavedVM{Name: "demo", Image: "base", Policy: withSecret, Owner: 1005}); err != nil {
		t.Fatal(err)
	}
	l, _, _ := d.listTypedSecrets(1005)
	if len(l) != 2 {
		t.Fatalf("list %v", l)
	}
	for _, s := range l {
		switch s.Name {
		case "gh":
			if len(s.UsedBy) != 1 || s.UsedBy[0] != "demo" {
				t.Errorf("gh used by %v", s.UsedBy)
			}
		case "unused":
			if len(s.UsedBy) != 0 {
				t.Errorf("unused used by %v", s.UsedBy)
			}
		}
	}
}

func TestNetworkShowsOnlyYourVMs(t *testing.T) {
	d := secretDaemon(t, filepath.Join(t.TempDir(), "secrets"))
	d.Saved, _ = OpenSaved("", d.Log)
	web := strings.Replace(pol, `"network":{}`, `"network":{"routes":[{"to":"api","port":8000}],"host_services":[{"port":8080}]}`, 1)
	web = strings.Replace(web, `"name":"demo"`, `"name":"web"`, 1)
	api := strings.Replace(pol, `"network":{}`, `"network":{"listen":[{"port":8000,"from":["web"]}],"end_to_end":"off_insecure"}`, 1)
	api = strings.Replace(api, `"name":"demo"`, `"name":"api"`, 1)
	if err := d.Saved.Put(SavedVM{Name: "web", Image: "base", Policy: web, Owner: 1005}); err != nil {
		t.Fatal(err)
	}
	if err := d.Saved.Put(SavedVM{Name: "api", Image: "base", Policy: api, Owner: 1000}); err != nil {
		t.Fatal(err)
	}
	mine := d.network(1005)
	if len(mine) != 1 || mine[0].Name != "web" || mine[0].Routes[0].To != "api" || len(mine[0].HostPorts) != 1 || mine[0].Running {
		t.Fatalf("1005 sees %+v", mine)
	}
	if all := d.network(0); len(all) != 2 || all[0].Name != "api" || all[0].E2E || !all[1].E2E {
		t.Fatalf("root sees %+v", all)
	}
	if other := d.network(4242); len(other) != 0 {
		t.Fatalf("a stranger sees %+v", other)
	}
}

func TestPoliciesForTheCaller(t *testing.T) {
	d := secretDaemon(t, filepath.Join(t.TempDir(), "secrets"))
	d.Saved, _ = OpenSaved("", d.Log)
	if err := d.Saved.Put(SavedVM{Name: "demo", Image: "base", Policy: pol, Owner: 1005}); err != nil {
		t.Fatal(err)
	}
	if l := d.policies(1005, ""); len(l) != 1 || l[0].Name != "demo" || l[0].Running {
		t.Fatalf("owner sees %+v", l)
	}
	if l := d.policies(1000, ""); len(l) != 0 {
		t.Fatalf("a stranger sees %+v", l)
	}
	// What a running VM reports parses back to the same policy.
	p, err := policy.Parse([]byte(pol))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(p)
	q, err := policy.Parse(b)
	if err != nil || !reflect.DeepEqual(p, q) {
		t.Fatalf("round trip: %v", err)
	}
	// The live-change rules are shared with apply.
	r := *p
	r.Resources.MemoryMiB *= 2
	want := fmt.Sprintf("memory %d MiB → %d MiB", p.Resources.MemoryMiB, r.Resources.MemoryMiB)
	if err := LiveChangeBlocker(p, &r); err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "saved while it is stopped") {
		t.Fatalf("blocker: %v", err)
	}
	if err := LiveChangeBlocker(p, p); err != nil {
		t.Fatal(err)
	}
}

// A5: a named policy read returns that VM only.
func TestPoliciesForOneVM(t *testing.T) {
	d, _ := newLife(t)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}))
	if l := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpPolicies, Name: "demo"})).Policies; len(l) != 1 || l[0].Name != "demo" {
		t.Fatalf("named read %+v", l)
	}
	if l := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpPolicies, Name: "other"})).Policies; len(l) != 0 {
		t.Fatalf("read of another name %+v", l)
	}
}

// A5: a reply over the frame limit becomes a short error the client can
// read, instead of a closed connection.
func TestReplyTooLargeIsAnError(t *testing.T) {
	big := helperipc.Response{Policies: []helperipc.VMPolicy{{Name: "demo", Text: strings.Repeat("x", int(helperipc.MaxFrame))}}}
	var buf bytes.Buffer
	err := proto.WriteMax(&buf, TypeResponse, big, helperipc.MaxFrame)
	if !errors.Is(err, proto.ErrTooLarge) || buf.Len() != 0 {
		t.Fatalf("err %v, %d bytes written", err, buf.Len())
	}
	writeTooLarge(slog.New(slog.NewTextHandler(io.Discard, nil)), &buf, helperipc.OpPolicies, err)
	var resp helperipc.Response
	if err := proto.ReadMax(&buf, TypeResponse, &resp, helperipc.MaxFrame); err != nil || !strings.Contains(resp.Error, "too large") || len(resp.Policies) != 0 {
		t.Fatalf("%v %+v", err, resp)
	}
	// Exactly at the limit still goes through.
	var at bytes.Buffer
	fits := helperipc.Response{Error: "x"}
	b, _ := json.Marshal(fits)
	fits.Error = strings.Repeat("x", int(helperipc.MaxFrame)-len(b))
	if err := proto.WriteMax(&at, TypeResponse, fits, helperipc.MaxFrame); err != nil {
		t.Fatalf("a reply at the limit: %v", err)
	}
}
