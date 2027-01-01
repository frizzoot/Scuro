package daemon

import (
	"bytes"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"scuro/internal/credential"
	"scuro/internal/olddata"
	"scuro/internal/policy"
	"scuro/internal/vaultbackup"
)

func TestReadOldSavedVMs(t *testing.T) {
	olddata.Each(t, func(t *testing.T, old olddata.Release) {
		dir := old.Dir(t, "daemon")
		quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
		saved, err := OpenSaved(dir, quiet)
		if err != nil {
			t.Fatal(err)
		}
		web, _ := saved.Get("web")
		if web.Label != "Web Server" || web.Image != "debian" || web.Owner != 1000 || web.Saved != 1798000000 || web.Instance != "4f1c5a0e2b7d4c6e" ||
			web.Definition == "" || web.Forget || len(web.LoginKeys) != 1 || web.Policy == "" {
			t.Errorf("web is %+v", web)
		}
		if p, err := policy.Parse([]byte(web.Policy)); err != nil || p.Image.RollbackProtection != "off_insecure" || p.Boot.TPM != "required" || p.Network.ByteBudget == nil {
			t.Errorf("the policy of web is %+v (%v)", p, err)
		}
		db, _ := saved.Get("db")
		if db.Label != "" || db.Owner != 1001 || !db.Forget {
			t.Errorf("db is %+v", db)
		}
		if len(saved.List()) != map[olddata.Release]int{olddata.Alpha1: 2, olddata.Alpha4: 3}[old] || len(saved.unreadable) != 0 {
			t.Errorf("read %d VMs, could not read %v", len(saved.List()), saved.unreadable)
		}
		before, ok, err := saved.previousPolicy(db, &vaultbackup.Boot{Image: "debian", ManifestDigest: "sha256:aa", Cmdline: "quiet"})
		if err != nil || !ok || before.Policy != db.Policy {
			t.Errorf("the earlier policy: %v, %v, %+v", ok, err, before)
		}
		if open, ok := saved.Get("open"); ok {
			p, err := policy.Parse([]byte(open.Policy))
			if err != nil || !p.Network.FullInternet() || !p.Network.HostExec || open.Image != "workbench" {
				t.Errorf("open is %+v (%v)", open, err)
			}
		}
		// A change is saved, and nothing else in the definition changes.
		if _, err := saved.SetLabel("web", "Shown Name"); err != nil {
			t.Fatal(err)
		}
		if saved, err = OpenSaved(dir, quiet); err != nil {
			t.Fatal(err)
		}
		again, _ := saved.Get("web")
		if again.Label != "Shown Name" || again.Definition != web.Definition || again.Policy != web.Policy {
			t.Errorf("after a change, web is %+v", again)
		}
	})
}

func TestReadOldControls(t *testing.T) {
	olddata.Each(t, func(t *testing.T, old olddata.Release) {
		state, problem := OpenControls(old.Dir(t, "daemon")).snapshot()
		if problem != "" {
			t.Fatal(problem)
		}
		if h := state.Holds[1000]; h != (controlHold{Network: true, VMs: true}) {
			t.Errorf("the hold of a user is %+v", h)
		}
		if h := state.Holds[controlHost]; h != (controlHold{VMs: true, Releasing: true}) {
			t.Errorf("the hold of the host is %+v", h)
		}
		want := controlTarget{Name: "web", Instance: "4f1c5a0e2b7d4c6e", Owner: 1000, OwnerKnown: true, Resume: true, Problem: "It did not stop in time"}
		if got := state.Targets[want.Instance]; got != want {
			t.Errorf("the VM is %+v", got)
		}
	})
}

// A plain store opens, also when this version seals it. So does a sealed one:
// its secrets are bound to the fields beside them.
func TestReadOldSecrets(t *testing.T) {
	olddata.Each(t, func(t *testing.T, old olddata.Release) {
		for name, c := range map[string]struct {
			dir  string
			seal bool
		}{
			"plain":           {"daemon/secrets", false},
			"plain, now seal": {"daemon/secrets", true},
			"sealed":          {"sealed-secrets", true},
		} {
			t.Run(name, func(t *testing.T) {
				dir := old.Dir(t, c.dir)
				d := secretDaemon(t, dir)
				if c.seal {
					if err := d.Secrets.EnableSeal(&fakeTPM{}); err != nil {
						t.Fatal(err)
					}
				}
				if v, err := d.Secrets.Get("github", 1000); err != nil || v != "made-up-token-2" {
					t.Errorf("github is %q (%v)", v, err)
				}
				if v, err := d.Secrets.ResolveHeader("api", 1000, credential.APIKey); err != nil || v != "made-up-api-key" {
					t.Errorf("api is %q (%v)", v, err)
				}
				if v, err := d.Secrets.ResolveBasic("registry", 1001); err != nil || v.Username != "reader" || v.Password != "made-up-password" {
					t.Errorf("registry is %+v (%v)", v, err)
				}
				if _, err := d.Secrets.Get("github", 1001); err == nil {
					t.Error("another user can read github")
				}
				if m, err := d.Secrets.meta("github"); err != nil || m.Revision != 2 || m.Owner != 1000 {
					t.Errorf("github has revision %d and owner %d (%v)", m.Revision, m.Owner, err)
				}
				if b, err := os.ReadFile(filepath.Join(dir, "github.json")); err != nil || bytes.Contains(b, []byte("made-up")) == c.seal {
					t.Errorf("the file has %s (%v)", b, err)
				}
			})
		}
	})
}
