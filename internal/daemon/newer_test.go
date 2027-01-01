package daemon

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/credential"
	"scuro/internal/helperipc"
	"scuro/internal/olddata"
	"scuro/internal/policy"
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
		"policy value":    {`"policy":"{\"version\":1,\"name\":\"web\",\"future\":[[[[[[[[null]]]]]]]]}"`, "policy"},
		"policy version":  {`"policy":"{\"version\":2,\"name\":\"web\"}"`, "policy"},
		"new policy":      {`"image":"x/y","policy":"{\"version\":2,\"Name\":null}"`, "policy", "image"},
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
			text := strings.Replace(pol, `"demo"`, `"web"`, 1)
			// What another user learns is the same as for a VM that loads.
			for _, c := range []struct {
				r     helperipc.Request
				other string
			}{
				{helperipc.Request{Op: helperipc.OpStartSaved, Name: "web"}, "web is not a saved VM"},
				{helperipc.Request{Op: helperipc.OpVaultUpgrade, Name: "web", VaultUpgrade: helperipc.VaultUpgradePlan, Policy: text, Image: "base"}, "web is not a saved VM"},
				{helperipc.Request{Op: helperipc.OpCreate, Policy: text, Image: "base"}, "there is already a saved VM with the hostname web"},
				{helperipc.Request{Op: helperipc.OpClone, Name: "db", NewName: "web"}, "there is already a saved VM with the hostname web"},
				{helperipc.Request{Op: helperipc.OpStart, Policy: text, Image: "base"}, "there is already a saved VM with the hostname web"},
				{helperipc.Request{Op: helperipc.OpStart, Policy: strings.Replace(text, `"vcpus"`, `"vault_mib":64,"vcpus"`, 1), Image: "base", ReuseVault: true}, "there is already a saved VM with the hostname web"},
				{helperipc.Request{Op: helperipc.OpRemove, Name: "web"}, "only the owner of the saved VM web or root may remove it"},
			} {
				what := c.r.Op
				if c.r.ReuseVault {
					what += " with a kept vault"
				}
				do := func(uid int) string {
					source, _ := saved.Get("db")
					source.Owner = uid
					if err := saved.Put(source); err != nil {
						t.Fatal(err)
					}
					return d.DoAs(uid, c.r).Error
				}
				notDamaged(t, what, do(1000))
				notDamaged(t, what+" by root", do(0))
				if got := do(1001); got != c.other {
					t.Errorf("%s: another user learns %q", what, got)
				}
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
		// A later format can break each rule that this version has for a file.
		"list":              {`"future_field":["a",{"b":null}]`},
		"field name":        {`"sha256":"a"`},
		"depth":             {`"future_field":{"a":{"b":{"c":{"d":{"e":{}}}}}}`},
		"version with list": {`"version":9,"name":["a"]`, "version", "name"},
		"type with list":    {`"type":"certificate","chain":["a"]`, "type"},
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
				for uid, other := range map[int]bool{1000: false, 0: false, 1001: true} {
					set := d.setTypedSecret(uid, "github", typedPayload(t, credential.Opaque, "new"), 0)
					remove := d.removeSecret(uid, "github")
					_, use := d.Secrets.Get("github", uid)
					start := d.checkSecrets(uid, &policy.Policy{Network: policy.Network{Secrets: []policy.SecretRule{{Name: "github"}}}})
					for what, err := range map[string]error{"set": set, "remove": remove, "use": use, "start": start} {
						switch {
						case err == nil:
							t.Errorf("%s by user %d: accepted", what, uid)
						case !other:
							notDamaged(t, what, err.Error())
						case !strings.HasPrefix(err.Error(), "secret github belongs to another user"):
							t.Errorf("%s: another user learns %q", what, err)
						}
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

// The value of a secret can be from a newer version too, sealed or not.
func TestSecretValueOfNewerVersion(t *testing.T) {
	for name, change := range map[string][2]string{
		"field":    {`"fields":{`, `"expires":[1],"fields":{`},
		"in field": {`"fields":{`, `"fields":{"hint":"a",`},
		"schema":   {`"schema":1`, `"schema":2`},
		"type":     {`"type":"opaque"`, `"type":"certificate"`},
	} {
		for _, sealed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s sealed %v", name, sealed), func(t *testing.T) {
				dir := filepath.Join(t.TempDir(), "secrets")
				d := secretDaemon(t, dir)
				if sealed {
					if err := d.Secrets.EnableSeal(&fakeTPM{}); err != nil {
						t.Fatal(err)
					}
				}
				if err := d.setTypedSecret(1000, "key", typedPayload(t, credential.Opaque, "made-up"), 0); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(dir, "key.json")
				v, err := d.Secrets.read("key")
				if err != nil {
					t.Fatal(err)
				}
				value := strings.Replace(string(mustJSON(t, v.Payload)), change[0], change[1], 1)
				var file map[string]any
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(data, &file); err != nil {
					t.Fatal(err)
				}
				if sealed {
					g, err := d.Secrets.gcm()
					if err != nil {
						t.Fatal(err)
					}
					nonce := make([]byte, g.NonceSize())
					file["sealed"] = base64.StdEncoding.EncodeToString(g.Seal(nonce, nonce, []byte(value), v.associatedData()))
				} else {
					file["payload"] = json.RawMessage(value)
				}
				later := mustJSON(t, file)
				if err := os.WriteFile(path, later, 0o600); err != nil {
					t.Fatal(err)
				}
				_, use := d.Secrets.Get("key", 1000)
				for what, err := range map[string]error{"use": use, "remove": d.removeSecret(1000, "key"), "remove by root": d.removeSecret(0, "key"),
					"set": d.setTypedSecret(1000, "key", typedPayload(t, credential.Opaque, "new"), 0)} {
					if err == nil {
						t.Errorf("%s: accepted", what)
						continue
					}
					notDamaged(t, what, err.Error())
				}
				if now, err := os.ReadFile(path); err != nil || !bytes.Equal(now, later) {
					t.Errorf("the file was changed (%v)", err)
				}
			})
		}
	}
}

// Another user learns nothing about a damaged secret or saved VM.
func TestDamagedFileOfAnotherUser(t *testing.T) {
	store := olddata.Alpha4.Dir(t, "daemon/secrets")
	path := filepath.Join(store, "github.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, bytes.Replace(data, []byte(`"revision":2`), []byte(`"revision":0`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	d := secretDaemon(t, store)
	set := func(uid int) error {
		return d.setTypedSecret(uid, "github", typedPayload(t, credential.Opaque, "new"), 0)
	}
	for what, err := range map[string]error{"set": set(1001), "remove": d.removeSecret(1001, "github")} {
		if err == nil || !strings.HasPrefix(err.Error(), "secret github belongs to another user") {
			t.Errorf("%s: %v", what, err)
		}
	}
	for what, err := range map[string]error{"set": set(1000), "remove": d.removeSecret(1000, "github")} {
		if err == nil || !strings.Contains(err.Error(), "damaged") {
			t.Errorf("%s by the owner: %v", what, err)
		}
	}
	if err := d.removeSecret(0, "github"); err != nil {
		t.Error(err)
	}
}

// What the controls of a newer version stop is not known, so all stays blocked.
func TestControlsOfNewerVersion(t *testing.T) {
	for name, change := range map[string][]string{"field": {`"future_field":true`}, "version": {`"version":2`, "version"}, "format": {`"version":2,"holds":[]`, "version", "holds"}} {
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
