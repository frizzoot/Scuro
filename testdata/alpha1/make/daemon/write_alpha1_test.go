package daemon

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"scuro/internal/credential"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
	"scuro/internal/vaultbackup"
)

func TestWriteAlpha1(t *testing.T) {
	out := os.Getenv("SCURO_ALPHA1")
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	state := filepath.Join(out, "daemon")

	saved, err := OpenSaved(state, slog.New(slog.NewTextHandler(io.Discard, nil)))
	check(err)
	web, err := os.ReadFile("testdata/web.json")
	check(err)
	db, err := os.ReadFile("testdata/db.json")
	check(err)
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g"
	check(saved.Put(SavedVM{Instance: "4f1c5a0e2b7d4c6e", Name: "web", Label: "Web Server", Image: "debian", Policy: string(web), Owner: 1000, Saved: 1798000000, LoginKeys: []string{key}}))
	check(saved.Put(SavedVM{Name: "db", Image: "debian", Policy: string(db), Owner: 1001, Saved: 1798000001, Forget: true}))
	v, _ := saved.Get("db")
	check(saved.savePreviousPolicy(v, &vaultbackup.Boot{Image: "debian", ManifestDigest: "sha256:aa", Cmdline: "quiet"}))

	controls := OpenControls(state)
	s := emptyControlState()
	s.Holds[1000] = controlHold{Network: true, VMs: true}
	s.Holds[controlHost] = controlHold{VMs: true, Releasing: true}
	s.Targets["4f1c5a0e2b7d4c6e"] = controlTarget{Name: "web", Instance: "4f1c5a0e2b7d4c6e", Owner: 1000, OwnerKnown: true, Resume: true, Problem: "It did not stop in time"}
	check(controls.save(s, true))

	login, err := credential.NewUsernamePassword("reader", "made-up-password")
	check(err)
	apiKey, err := credential.NewScalar(credential.APIKey, "made-up-api-key")
	check(err)
	for dir, seal := range map[string]bool{"daemon/secrets": false, "sealed-secrets": true} {
		d := secretDaemon(t, filepath.Join(out, dir))
		if seal {
			check(d.Secrets.EnableSeal(&fakeTPM{}))
		}
		check(d.setSecret(1000, "github", "made-up-token"))
		check(d.setSecret(1000, "github", "made-up-token-2"))
		check(d.setTypedSecret(1000, "api", apiKey, 0))
		check(d.setTypedSecret(1001, "registry", login, 0))
	}

	// What a program and the daemon say when a package is installed.
	ipc := filepath.Join(out, "messages")
	check(os.MkdirAll(ipc, 0o755))
	frame := func(name string, kind proto.Type, v any) {
		f, err := os.Create(filepath.Join(ipc, name))
		check(err)
		check(proto.WriteMax(f, kind, v, helperipc.MaxFrame))
		check(f.Close())
	}
	frame("upgrade-check.request", helperipc.TypeRequest, helperipc.Request{Op: helperipc.OpUpgradeCheck})
	frame("upgrade-check.ready", helperipc.TypeResponse, helperipc.Response{})
	frame("upgrade-check.running", helperipc.TypeResponse, helperipc.Response{Error: "VMs are running or paused. Stop them with scuro stop NAME, then retry the operation."})
}
