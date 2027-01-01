package daemon

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/olddata"
)

// notDamaged checks that an error blames the version and does not tell the
// person to remove a good file.
func notDamaged(t *testing.T, what, text string) {
	t.Helper()
	if !strings.Contains(text, "newer version of Scuro") || !strings.Contains(text, "Update Scuro") {
		t.Errorf("%s does not name the newer version: %q", what, text)
	}
	for _, bad := range []string{"json:", "damaged", "scuro rm", "secret rm", "repair"} {
		if strings.Contains(text, bad) {
			t.Errorf("%s says %q: %q", what, bad, text)
		}
	}
}

func TestSavedVMOfNewerVersion(t *testing.T) {
	for name, change := range map[string][]string{
		"field":           {`"future_field":true`},
		"policy field":    {`"policy":"{\"version\":1,\"name\":\"web\",\"future_field\":true}"`, "policy"},
		"changed already": {`"definition":"AAAA","future_field":{"a":[1]}`, "definition"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := olddata.Alpha4.Dir(t, "daemon")
			unchanged := olddata.Later(t, filepath.Join(dir, "web.json"), change[0], change[1:]...)
			saved, err := OpenSaved(dir, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := saved.Get("db"); !ok {
				t.Error("another VM was lost")
			}
			d, _ := newLife(t)
			d.Saved = saved
			for _, r := range []helperipc.Request{
				{Op: helperipc.OpStartSaved, Name: "web"},
				{Op: helperipc.OpCreate, Policy: strings.Replace(pol, `"demo"`, `"web"`, 1), Image: "base"},
			} {
				notDamaged(t, r.Op, d.DoAs(1000, r).Error)
			}
			if got := d.DoAs(1001, helperipc.Request{Op: helperipc.OpStartSaved, Name: "web"}).Error; got != "web is not a saved VM" {
				t.Errorf("another user learns %q", got)
			}
			for uid, want := range map[int]bool{1000: true, 0: true, 1001: false} {
				r := d.DoAs(uid, helperipc.Request{Op: helperipc.OpList, All: true})
				if r.Error != "" || (len(r.Unread) == 1) != want {
					t.Fatalf("the list of user %d: %+v", uid, r)
				}
				if want {
					notDamaged(t, "the list", r.Unread[0].Problem)
				}
			}
			db, _ := saved.Get("db")
			db.Name = "web"
			if err := saved.Put(db); err == nil {
				t.Error("a new VM replaced it")
			}
			unchanged()
		})
	}
}

func TestSecretsOfNewerVersion(t *testing.T) {
	for name, change := range map[string][]string{
		"field":   {`"future_field":true`},
		"version": {`"version":9`, "version"},
		"schema":  {`"schema":9`, "schema"},
		"type":    {`"type":"certificate"`, "type"},
	} {
		for _, dir := range []string{"daemon/secrets", "sealed-secrets"} {
			t.Run(name+" in "+dir, func(t *testing.T) {
				store := olddata.Alpha4.Dir(t, dir)
				unchanged := olddata.Later(t, filepath.Join(store, "github.json"), change[0], change[1:]...)
				d := secretDaemon(t, store)
				if err := d.Secrets.EnableSeal(&fakeTPM{}); err != nil {
					t.Fatal(err)
				}
				_, err := d.Secrets.Get("github", 1000)
				if err == nil {
					t.Fatal("it was read")
				}
				notDamaged(t, "the secret", err.Error())
				for uid, want := range map[int]bool{1000: true, 0: true, 1001: false} {
					r := d.DoAs(uid, helperipc.Request{Op: helperipc.OpSecretListTyped})
					if r.Error != "" || (len(r.Unread) == 1 && r.Unread[0].Name == "github") != want {
						t.Errorf("the list of user %d: %+v", uid, r)
					}
				}
				if _, err := d.Secrets.Get("api", 1000); err != nil {
					t.Errorf("another secret: %v", err)
				}
				unchanged()
			})
		}
	}
	// A damaged file is still called one.
	store := olddata.Alpha4.Dir(t, "daemon/secrets")
	if err := os.WriteFile(filepath.Join(store, "github.json"), []byte(`{"version":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := secretDaemon(t, store).Secrets.Get("github", 1000); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Errorf("a damaged secret: %v", err)
	}
}

// What the controls of a newer version stop is not known, so all stays blocked.
func TestControlsOfNewerVersion(t *testing.T) {
	for name, change := range map[string][]string{"field": {`"future_field":true`}, "version": {`"version":2`, "version"}} {
		t.Run(name, func(t *testing.T) {
			dir := olddata.Alpha4.Dir(t, "daemon")
			unchanged := olddata.Later(t, filepath.Join(dir, "control/state.json"), change[0], change[1:]...)
			c := OpenControls(dir)
			_, problem := c.snapshot()
			notDamaged(t, "the problem", problem)
			if !c.TrafficBlocked(4711) || !c.executionHeld(4711) {
				t.Error("something may run")
			}
			if err := c.changeable(); err == nil {
				t.Error("the controls can be changed")
			} else {
				notDamaged(t, "a change", err.Error())
			}
			unchanged()
		})
	}
}
