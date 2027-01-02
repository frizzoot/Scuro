package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/helper"
	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
	"scuro/internal/recipe"
)

// savedBuild is the build of workbench that signerHost has a recipe of.
var savedBuild = "sha256:" + strings.Repeat("4", 64)

// signerHost is the key directory of a user, with a saved recipe, and the stores of
// a host that trusts the key for debian and has that image.
func signerHost(t *testing.T) (k keyReplacer, old string, imageOK func() bool) {
	t.Helper()
	k = keyReplacer{dir: t.TempDir(), recipes: recipe.Store{Dir: filepath.Join(t.TempDir(), "recipes")}, stores: helper.KeyStores{Keys: t.TempDir(), Images: t.TempDir(), Volumes: t.TempDir()},
		confirm: func() error { return nil }}
	os.Chmod(k.stores.Keys, 0o755)
	k.root = func(data []byte) error {
		var r helper.KeyReplacement
		if err := json.Unmarshal(data, &r); err != nil {
			return err
		}
		return k.stores.Replace(r)
	}
	pub, priv, err := imagesig.Generate()
	if err != nil {
		t.Fatal(err)
	}
	key, err := imagesig.ParsePrivate(priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	image, manifest := filepath.Join(k.stores.Images, "debian"), []byte(`{"release":4}`)
	os.Mkdir(image, 0o755)
	for file, data := range map[string][]byte{
		filepath.Join(k.dir, pubFile):                 pub,
		filepath.Join(k.dir, keyFile):                 priv,
		filepath.Join(k.stores.Keys, "local-ann.pub"): append(bytes.Clone(pub), "scope debian\n"...),
		filepath.Join(image, "manifest.json"):         manifest,
		filepath.Join(image, "manifest.sig"):          imagesig.Sign(key, "debian", manifest),
	} {
		mode := os.FileMode(0o644)
		if strings.HasSuffix(file, ".key") {
			mode = 0o600
		}
		if err := os.WriteFile(file, data, mode); err != nil {
			t.Fatal(err)
		}
	}
	saved, err := k.recipes.Stage(recipe.Record{Image: "workbench", Manifest: savedBuild, Inputs: recipe.Inputs{Spec: testBuilderResolved(t).Spec}}, key)
	if err == nil {
		err = saved.Finish(savedBuild)
	}
	if err != nil {
		t.Fatal(err)
	}
	return k, key.Public().ID, func() bool {
		keys, err := helper.ReadImageKeys(k.stores.Keys, false)
		if err != nil {
			t.Fatal(err)
		}
		sig, _ := os.ReadFile(filepath.Join(image, "manifest.sig"))
		_, err = imagesig.Verify(keys, "debian", manifest, sig)
		return err == nil
	}
}

// checkReplaced checks that the host and the user have the same new key, and
// that the old pair stays as files.
func checkReplaced(t *testing.T, k keyReplacer, old string, imageOK func() bool) {
	t.Helper()
	key, mine := k.current()
	pub, err := imagesig.ReadPublicFile(filepath.Join(k.dir, pubFile))
	if !mine || key.ID == old || err != nil || pub.ID != key.ID {
		t.Fatalf("the pair of the user: %v %s %s %v", mine, key.ID, pub.ID, err)
	}
	trusted, err := imagesig.ReadPublicFile(filepath.Join(k.stores.Keys, "local-ann.pub"))
	if err != nil || trusted.ID != key.ID || len(trusted.Scope) != 1 || trusted.Scope[0] != "debian" {
		t.Fatalf("the host trusts %s for %v: %v", trusted.ID, trusted.Scope, err)
	}
	if !imageOK() {
		t.Fatal("the image does not start with the new key")
	}
	if kept, err := imagesig.ReadPublicFile(k.old(old, ".pub")); err != nil || kept.ID != old {
		t.Fatal("no old public key:", err)
	}
	if _, err := os.Lstat(filepath.Join(k.dir, nextKeyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the new key has a second file:", err)
	}
	if f, err := k.recipes.Find("workbench", savedBuild, []imagesig.PublicKey{key}); err != nil || f == nil || !f.Verified || f.Publisher != key.ID {
		t.Fatalf("the recipe did not get the new signature: %+v %v", f, err)
	}
}

func TestReplaceKey(t *testing.T) {
	k, old, imageOK := signerHost(t)
	var out bytes.Buffer
	if err := k.run("", true, &out); err != nil || !strings.Contains(out.String(), "debian release 4") || !strings.Contains(out.String(), old) {
		t.Fatalf("dry run: %v\n%s", err, out.String())
	}
	k.confirm = func() error { return errors.New("no") }
	if err := k.run("", false, &out); err == nil {
		t.Fatal("went on without a yes")
	}
	if entries, _ := os.ReadDir(k.dir); len(entries) != 2 {
		t.Fatal("made files before the yes:", entries)
	}
	k.confirm = func() error { return nil }
	if err := k.run("", false, &out); err != nil {
		t.Fatal(err)
	}
	checkReplaced(t, k, old, imageOK)
	if kept, err := loadSigningKey(k.old(old, ".key")); err != nil || kept.Public().ID != old {
		t.Fatal("no old private key:", err)
	}
	if err := k.run(old, false, &out); err == nil || !strings.Contains(err.Error(), "nothing to replace") {
		t.Fatal("replaced the old key twice:", err)
	}
}

// The same command finishes a replacement, wherever the last one stopped.
func TestReplaceKeyGoesOn(t *testing.T) {
	stop := errors.New("stopped")
	for name, test := range map[string]struct {
		root func(k keyReplacer, root func([]byte) error) func([]byte) error
		cut  func(k keyReplacer, old string) error
	}{
		"before the host changed": {root: func(keyReplacer, func([]byte) error) func([]byte) error {
			return func([]byte) error { return stop }
		}},
		"after the host changed": {root: func(_ keyReplacer, root func([]byte) error) func([]byte) error {
			return func(data []byte) error { return errors.Join(root(data), stop) }
		}},
		"between the two key files": {root: func(k keyReplacer, root func([]byte) error) func([]byte) error {
			return func(data []byte) error {
				next, err := k.next()
				if err != nil {
					return err
				}
				key, _ := k.current()
				_, signed := k.recipes.SignAgain(key, next) // this comes before the files
				return errors.Join(root(data), signed, os.Rename(filepath.Join(k.dir, keyFile), k.old(key.ID, ".key")),
					os.WriteFile(filepath.Join(k.dir, pubFile), imagesig.MarshalPublic(next.Public()), 0o644), stop)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			k, old, imageOK := signerHost(t)
			root := k.root
			k.root = test.root(k, root)
			var out bytes.Buffer
			if err := k.run("", false, &out); !errors.Is(err, stop) {
				t.Fatal(err)
			}
			if !imageOK() {
				t.Fatal("the image does not start after the interruption")
			}
			k.root = root
			if err := k.run("", false, &out); err != nil {
				t.Fatal(err)
			}
			checkReplaced(t, k, old, imageOK)
		})
	}
}

// A lost private key, with and without a new pair from scuro image keygen.
func TestReplaceALostKey(t *testing.T) {
	var out bytes.Buffer
	k, old, imageOK := signerHost(t)
	os.Remove(filepath.Join(k.dir, keyFile))
	if err := k.run("", false, &out); err != nil {
		t.Fatal(err)
	}
	checkReplaced(t, k, old, imageOK)

	k, old, imageOK = signerHost(t)
	os.Remove(filepath.Join(k.dir, keyFile))
	os.Remove(filepath.Join(k.dir, pubFile))
	if err := k.run("", false, &out); err == nil || !strings.Contains(err.Error(), "-old") {
		t.Fatal("no old key, no message about it:", err)
	}
	if err := imageKeygen([]string{"-dir", k.dir}, &out, &out); err != nil {
		t.Fatal(err)
	}
	made, _ := k.current()
	if err := k.run("", false, &out); err == nil || !strings.Contains(err.Error(), "nothing to replace") {
		t.Fatal("replaced a key that the host never trusted:", err)
	}
	const other = "has no copy of this key"
	if strings.Contains(out.String(), other) {
		t.Fatal("does not know the key of the user:", out.String())
	}
	// It stops just after the host changed, and the same command goes on.
	stop, root := errors.New("stopped"), k.root
	k.root = func(data []byte) error { return errors.Join(root(data), stop) }
	if err := k.run(old, false, &out); !errors.Is(err, stop) {
		t.Fatal(err)
	}
	if err := k.run(old, false, &out); err != nil {
		t.Fatal(err)
	}
	if err := k.run(old, false, &out); err == nil || !strings.Contains(err.Error(), "nothing to replace") {
		t.Fatal("replaced the key twice:", err)
	}
	if !strings.Contains(out.String(), other) {
		t.Fatal("no word about a key that the user has no file of:", out.String())
	}
	checkReplaced(t, k, old, imageOK)
	if key, _ := k.current(); key.ID != made.ID {
		t.Fatal("made one more key")
	}
}

// The whole key directory is gone. The command shows which keys the host trusts, and
// makes the directory only after the yes.
func TestReplaceKeyWithoutTheKeyFolder(t *testing.T) {
	k, old, imageOK := signerHost(t)
	home := k.dir
	k.dir = filepath.Join(home, ".config", "scuro")
	release, _, err := imagesig.Generate()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(k.stores.Keys, helperipc.ReleaseKeyFile), release, 0o644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := k.run("", false, &out); err == nil || !strings.Contains(err.Error(), "-old") {
		t.Fatal("no old key, no message about it:", err)
	}
	if got := out.String(); !strings.Contains(got, old) || !strings.Contains(got, "local-ann.pub (debian)") || strings.Contains(got, helperipc.ReleaseKeyFile) {
		t.Fatal("does not list the keys that can be replaced:", got)
	}
	if err := k.run(old, true, &out); err != nil {
		t.Fatal(err)
	}
	no := errors.New("no")
	k.confirm = func() error { return no }
	if err := k.run(old, false, &out); !errors.Is(err, no) {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Dir(k.dir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("made the directory before the yes:", err)
	}
	k.confirm = func() error { return nil }
	if err := k.run(old, false, &out); err != nil {
		t.Fatal(err)
	}
	checkReplaced(t, k, old, imageOK)
	if fi, err := os.Stat(k.dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatal("the key directory is open to others:", fi.Mode(), err)
	}
}

// A user without a key pair can find only the ID of the release key on the host.
func TestReplaceKeyRefusesTheReleaseKey(t *testing.T) {
	k, old, imageOK := signerHost(t)
	if err := os.Rename(filepath.Join(k.stores.Keys, "local-ann.pub"), filepath.Join(k.stores.Keys, helperipc.ReleaseKeyFile)); err != nil {
		t.Fatal(err)
	}
	k.confirm = func() error { t.Error("asked"); return nil }
	for _, dry := range []bool{true, false} {
		if err := k.run(old, dry, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "the key of the Scuro releases") {
			t.Errorf("dry run %v: %v", dry, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(k.dir, nextKeyFile)); err == nil || !imageOK() {
		t.Error("something changed")
	}
}

// A crash of the host can leave the same build in two directories.
func TestKeyUseNamesABuildOnce(t *testing.T) {
	var out strings.Builder
	writeKeyUse(&out, "id", helper.KeyUse{Items: []helper.SignedItem{
		{Kind: helper.SignedBuild, Name: "debian", Release: 10, Dir: "one"},
		{Kind: helper.SignedBuild, Name: "debian", Release: 10, Dir: "two"},
		{Kind: helper.SignedBuild, Name: "debian", Release: 9, Dir: "three"},
	}})
	if !strings.Contains(out.String(), "debian release 10, debian release 9\n") {
		t.Fatal(out.String())
	}
}
