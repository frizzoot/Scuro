package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/imagebuild"
	"scuro/internal/imagesig"
	"scuro/internal/recipe"
)

func TestBuildOrigin(t *testing.T) {
	root := t.TempDir()
	shipped := filepath.Join(root, "images", "workbench", "spec.json")
	own := filepath.Join(t.TempDir(), "spec.json")
	os.MkdirAll(filepath.Dir(shipped), 0o755)
	for _, path := range []string{shipped, own} {
		os.WriteFile(path, []byte(`{"version":1}`), 0o644)
	}
	sum := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(`{"version":1}`)))
	for name, test := range map[string]struct {
		path   string
		set    []string
		want   recipe.Origin
		custom bool
		text   string
	}{
		"a recipe of Scuro":     {shipped, []string{"y", "compress", "remember"}, recipe.Origin{Recipe: "workbench", SHA256: sum}, false, "workbench of Scuro"},
		"with another package":  {shipped, []string{"package", "y"}, recipe.Origin{Recipe: "workbench", SHA256: sum, Options: []string{"package"}}, true, "workbench of Scuro, changed with -package"},
		"with another name":     {shipped, []string{"name", "snapshot"}, recipe.Origin{Recipe: "workbench", SHA256: sum, Options: []string{"name", "snapshot"}}, true, "workbench of Scuro, changed with -name -snapshot"},
		"an own build file":     {own, nil, recipe.Origin{SHA256: sum}, true, "Your own build file"},
		"only options of build": {"", []string{"name", "package"}, recipe.Origin{Options: []string{"name", "package"}}, true, "Options of scuro build, changed with -name -package"},
	} {
		set := map[string]bool{}
		for _, s := range test.set {
			set[s] = true
		}
		got, err := buildOrigin(root, test.path, set)
		if err != nil || got.Recipe != test.want.Recipe || got.SHA256 != test.want.SHA256 || !slices.Equal(got.Options, test.want.Options) ||
			got.Custom() != test.custom || originText(got) != test.text {
			t.Errorf("%s: %+v %q %v", name, got, originText(got), err)
		}
	}
	for want, test := range map[string]struct {
		spec imagebuild.Spec
		set  map[string]bool
	}{
		recipe.FromScuro:  {},
		recipe.FromSpec:   {spec: imagebuild.Spec{Snapshot: "20261227T000000Z"}},
		recipe.FromOption: {spec: imagebuild.Spec{Snapshot: "20261227T000000Z"}, set: map[string]bool{"snapshot": true}},
	} {
		if got := snapshotFrom(&test.spec, test.set); got != want {
			t.Errorf("the archive date is from %q, want %q", got, want)
		}
	}
}

// builtImage is the directory of a signed image, and what keeps its recipe.
func builtImage(t *testing.T) (k *recipeKeeper, dir, manifest string, key imagesig.PublicKey, warnings *bytes.Buffer) {
	t.Helper()
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	var out bytes.Buffer
	keys := t.TempDir()
	if err := imageKeygen([]string{"-dir", keys}, &out, &out); err != nil {
		t.Fatal(err)
	}
	key, err := imagesig.ReadPublicFile(filepath.Join(keys, pubFile))
	if err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir()
	text := []byte(`{"version":4,"release":3,"kernel_sha256":"k","agent_sha256":"a","inventory_sha256":"i"}`)
	os.WriteFile(filepath.Join(dir, "manifest.json"), text, 0o644)
	priv, err := loadSigningKey(filepath.Join(keys, keyFile))
	if err != nil {
		t.Fatal(err)
	}
	defer priv.Destroy()
	os.WriteFile(filepath.Join(dir, "manifest.sig"), imagesig.Sign(priv, "workbench", text), 0o644)
	r := testBuilderResolved(t)
	r.BuilderSecuritySource = "https://snapshot.debian.org/archive/debian-security/20261227T000000Z/"
	warnings = new(bytes.Buffer)
	k, err = newRecipeKeeper(r, recipe.Origin{Recipe: "workbench"}, recipe.FromScuro, "zstd", filepath.Join(keys, keyFile), warnings)
	if err != nil {
		t.Fatal(err)
	}
	return k, dir, fmt.Sprintf("sha256:%x", sha256.Sum256(text)), key, warnings
}

func TestBuildSavesItsRecipe(t *testing.T) {
	failed := errors.New("the publication failed")
	for name, test := range map[string]struct {
		now    string // the manifest that is installed afterwards, or "this"
		nowErr error
		failed error
		kept   bool
		warns  bool
	}{
		"installed":                       {now: "this", kept: true},
		"another build won":               {now: "sha256:other"},
		"failed":                          {now: "sha256:older", failed: failed},
		"failed without an earlier image": {failed: failed},
		"the service does not answer":     {nowErr: errors.New("no answer"), kept: true, warns: true},
		"failed, and no answer":           {nowErr: errors.New("no answer"), failed: failed, kept: true},
	} {
		t.Run(name, func(t *testing.T) {
			k, dir, manifest, key, warnings := builtImage(t)
			if test.now == "this" {
				test.now = manifest
			}
			k.installed = func(image string) (string, error) { return test.now, test.nowErr }
			k.published(dir, "none")(test.failed)
			f, err := k.store.Find("workbench", manifest, []imagesig.PublicKey{key})
			if err != nil || (f != nil) != test.kept || (warnings.Len() > 0) != test.warns {
				t.Fatalf("%+v %v %s", f, err, warnings)
			}
			if !test.kept {
				return
			}
			r := f.Record
			if !f.Verified || r.Release != 3 || r.Result.KernelSHA256 != "k" || r.Result.AgentSHA256 != "a" || r.Result.InventorySHA256 != "i" ||
				r.Result.Compression != "none" || r.Inputs.Compression != "zstd" || r.Inputs.SourceDateEpoch != 1798329600 ||
				len(r.Inputs.Sources) != 2 || !strings.HasPrefix(r.Inputs.WorkloadSHA256, "sha256:") || !slices.Equal(r.Inputs.Spec.Packages, []string{"ca-certificates", "curl", "git"}) {
				t.Errorf("the record is %+v", r)
			}
		})
	}

	// A recipe never has another signer than its image.
	k, dir, manifest, key, warnings := builtImage(t)
	other := t.TempDir()
	if err := imageKeygen([]string{"-dir", other}, new(bytes.Buffer), new(bytes.Buffer)); err != nil {
		t.Fatal(err)
	}
	k.keyPath, k.installed = filepath.Join(other, keyFile), func(string) (string, error) { return manifest, nil }
	k.published(dir, "none")(nil)
	if f, err := k.store.Find("workbench", manifest, []imagesig.PublicKey{key}); f != nil || err != nil || !strings.Contains(warnings.String(), "signing key changed") {
		t.Errorf("another signing key: %+v %v %s", f, err, warnings)
	}

	// A record that cannot be written does not stop the installation.
	k, dir, _, _, warnings = builtImage(t)
	os.MkdirAll(k.store.Dir, 0o755)
	os.Chmod(k.store.Dir, 0o755)
	k.published(dir, "none")(nil)
	if !strings.Contains(warnings.String(), "its recipe may not be saved") {
		t.Errorf("no warning: %s", warnings)
	}
}

func TestShowRecipe(t *testing.T) {
	k, dir, manifest, key, _ := builtImage(t)
	k.installed = func(string) (string, error) { return manifest, nil }
	im := &helperipc.ImageInfo{Name: "workbench", Manifest: manifest}
	show := func(im *helperipc.ImageInfo, keys []imagesig.PublicKey, asJSON bool) (int, string, string) {
		var out, errb bytes.Buffer
		rc := showRecipe(k.store, "workbench", im, keys, asJSON, &out, &errb)
		return rc, out.String(), errb.String()
	}
	trusted := []imagesig.PublicKey{key}
	if rc, out, errs := show(im, trusted, false); rc != 1 || out != "" || !strings.Contains(errs, "No recipe is saved for the image workbench") {
		t.Fatal(rc, out, errs)
	}
	k.published(dir, "none")(nil)
	rc, out, errs := show(im, trusted, false)
	if rc != 0 || errs != "" || strings.Contains(out, "Warning") || !strings.Contains(out, "workbench release 3") ||
		!strings.Contains(out, "trixie, archive date 2026-12-27 (default of Scuro)") || !strings.Contains(out, "ca-certificates curl git") {
		t.Fatal(rc, out, errs)
	}
	for state, test := range map[string]struct {
		im   *helperipc.ImageInfo
		keys []imagesig.PublicKey
		warn string
	}{
		recipeCurrent:   {im, trusted, ""},
		recipeOther:     {&helperipc.ImageInfo{Name: "workbench", Manifest: "sha256:" + strings.Repeat("0", 64)}, trusted, "is not for the installed image"},
		recipeUntrusted: {im, nil, "signature"},
	} {
		if _, out, _ := show(test.im, test.keys, false); !strings.Contains(out, test.warn) || test.warn == "" && strings.Contains(out, "Warning") {
			t.Errorf("%s: %s", state, out)
		}
		rc, out, _ := show(test.im, test.keys, true)
		var got struct {
			State  string
			Recipe recipe.Record
		}
		if err := json.Unmarshal([]byte(out), &got); rc != 0 || err != nil || got.State != state || got.Recipe.Manifest != manifest {
			t.Errorf("%s: %d %s %v", state, rc, out, err)
		}
	}
	if _, out, _ := show(nil, trusted, false); !strings.Contains(out, "is not for the installed image") {
		t.Error(out)
	}
	forget := func() string {
		var out, errb bytes.Buffer
		if rc := imageRecipe([]string{"forget", "workbench"}, &out, &errb); rc != 0 || errb.Len() != 0 {
			t.Fatal(rc, errb.String())
		}
		return out.String()
	}
	if out := forget(); !strings.Contains(out, "Deleted the recipe") {
		t.Error(out)
	}
	if out := forget(); !strings.Contains(out, "No recipe is saved") {
		t.Error(out)
	}
}
