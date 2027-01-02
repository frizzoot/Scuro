package helper

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
)

// keyPair is a new signing key with its public file.
func keyPair(t *testing.T) (*imagesig.PrivateKey, []byte) {
	t.Helper()
	pub, priv, err := imagesig.Generate()
	if err != nil {
		t.Fatal(err)
	}
	key, err := imagesig.ParsePrivate(priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	return key, pub
}

// signedHost has an image with a vault that needs its older build, and two
// volumes. The test key signed all of them.
func signedHost(t *testing.T) (*Server, KeyStores, string) {
	t.Helper()
	s, old := restoredVault(t)
	if err := replaceImage(t, s, releaseManifest("2")); err != nil {
		t.Fatal(err)
	}
	s.cfg.VolumesDir = t.TempDir()
	os.Chmod(s.cfg.VolumesDir, 0o755)
	for _, name := range []string{"nvidia-1", "models"} {
		dir := filepath.Join(s.cfg.VolumesDir, name)
		os.Mkdir(dir, 0o755)
		manifest := []byte(`{"volume":"` + name + `"}`)
		os.WriteFile(filepath.Join(dir, "manifest.json"), manifest, 0o644)
		os.WriteFile(filepath.Join(dir, "manifest.sig"), imagesig.SignVolume(testKey.priv, name, manifest), 0o644)
	}
	// The file of an account, and the record of the GPU setup.
	pub := string(imagesig.MarshalPublic(testKey.pub))
	os.Remove(filepath.Join(s.cfg.ImageKeysDir, "test.pub"))
	for file, limits := range map[string]string{"local-alex.pub": "scope base\n", "gpu.pub": "scope nvidia-*\nusage volume\n"} {
		if err := os.WriteFile(filepath.Join(s.cfg.ImageKeysDir, file), []byte(pub+limits), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return s, KeyStores{s.cfg.ImageKeysDir, s.cfg.ImagesDir, s.cfg.VolumesDir, false}, old.ManifestDigest
}

func replacement(t *testing.T, st KeyStores, key *imagesig.PrivateKey, pub []byte) KeyReplacement {
	t.Helper()
	use, err := st.Uses(testKey.pub.ID)
	if err != nil {
		t.Fatal(err)
	}
	r := KeyReplacement{Old: testKey.pub.ID, New: pub, Signatures: map[string][]byte{}}
	for _, item := range use.Items {
		r.Signatures[item.ID()] = item.Sign(key)
	}
	return r
}

func TestUsesOfAKey(t *testing.T) {
	_, st, _ := signedHost(t)
	use, err := st.Uses(testKey.pub.ID)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, i := range use.Items {
		got = append(got, i.Kind+" "+i.Name+" "+strings.Repeat("*", int(i.Release)))
	}
	// The host does not trust the key for the volume models.
	if strings.Join(got, ",") != "image base **,build base *,volume nvidia-1 " || len(use.Grants) != 2 ||
		len(use.Unusable) != 1 || filepath.Base(use.Unusable[0]) != "models" {
		t.Fatalf("found %q, %d grants, unusable %q", got, len(use.Grants), use.Unusable)
	}
	other, _ := keyPair(t)
	if use, err := st.Uses(other.Public().ID); err != nil || len(use.Items)+len(use.Grants)+len(use.Unusable) != 0 {
		t.Fatalf("another key: %+v, %v", use, err)
	}
}

func TestReplaceKey(t *testing.T) {
	s, st, older := signedHost(t)
	key, pub := keyPair(t)
	r := replacement(t, st, key, pub)
	files := func() map[string]string {
		got := map[string]string{}
		for _, dir := range []string{st.Keys, st.Images, st.Volumes} {
			filepath.WalkDir(dir, func(path string, e os.DirEntry, err error) error {
				if data, err := os.ReadFile(path); err == nil && filepath.Base(filepath.Dir(path)) != ".locks" {
					got[path] = string(data)
				}
				return nil
			})
		}
		return got
	}
	before := files()

	// Nothing changes unless each signature is there and right.
	wrong, _ := keyPair(t)
	for id := range r.Signatures {
		bad := KeyReplacement{Old: r.Old, New: r.New, Signatures: maps.Clone(r.Signatures)}
		delete(bad.Signatures, id)
		if err := st.Replace(bad); err == nil || !strings.Contains(err.Error(), "Nothing was changed") {
			t.Errorf("without the signature of %s: %v", id, err)
		}
		bad = replacement(t, st, wrong, pub)
		if err := st.Replace(bad); err == nil {
			t.Error("accepted the signatures of another key")
		}
	}
	for name, bad := range map[string]KeyReplacement{
		"same key":   {Old: r.Old, New: imagesig.MarshalPublic(testKey.pub), Signatures: r.Signatures},
		"limited":    {Old: r.Old, New: append(pub[:len(pub):len(pub)], "scope base\n"...), Signatures: r.Signatures},
		"not a key":  {Old: r.Old, New: []byte("x"), Signatures: r.Signatures},
		"unknown ID": {Old: strings.Repeat("0", 64), New: r.New, Signatures: r.Signatures},
	} {
		if err := st.Replace(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if !maps.Equal(before, files()) {
		t.Fatal("a refused replacement changed a file")
	}

	if err := st.Replace(r); err != nil {
		t.Fatal(err)
	}
	after := files()
	if len(after) != len(before) {
		t.Errorf("%d files became %d", len(before), len(after))
	}
	for path, old := range before {
		signed := filepath.Base(path) == "manifest.sig" && !strings.Contains(path, "models")
		if want := signed || filepath.Dir(path) == st.Keys; (after[path] != old) != want {
			t.Errorf("%s changed: %v, want %v", path, after[path] != old, want)
		}
	}
	checkReplaced(t, s, st, older, key.Public())
}

func checkReplaced(t *testing.T, s *Server, st KeyStores, older string, next imagesig.PublicKey) {
	t.Helper()
	old, err := st.Uses(testKey.pub.ID)
	if err != nil || len(old.Grants)+len(old.Items) != 0 {
		t.Errorf("the old key is still in use: %+v, %v", old, err)
	}
	use, err := st.Uses(next.ID)
	if err != nil || len(use.Grants) != 2 || len(use.Items) != 3 {
		t.Errorf("the new key has %+v, %v", use, err)
	}
	keys, err := LoadTrustedKeys(st.Keys, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.loadVaultBootImage("base", older, keys); err != nil {
		t.Errorf("the vault has lost its build: %v", err)
	}
	if r := s.Do(helperipc.Request{Op: helperipc.OpImages}); len(r.Images) != 1 || r.Images[0].Publisher != next.ID || r.Images[0].Release != 2 {
		t.Errorf("the image is %+v", r.Images)
	}
	if r := s.recoverImages(""); r.Error != "" || keptBuilds(t, s) != 1 || strings.Contains(r.ImageRecovery[0].Reason, "unrecognized") {
		t.Errorf("the kept build is %+v", r)
	}
}

// Each point where it can stop leaves everything usable, and the same command
// finishes it.
func TestReplaceKeyAfterAnInterruption(t *testing.T) {
	s, st, older := signedHost(t)
	key, pub := keyPair(t)
	r := replacement(t, st, key, pub)

	// It stopped after the new trust, and after one signature.
	image := filepath.Join(st.Images, "base", "manifest.sig")
	added := filepath.Join(st.Keys, "local-alex-"+key.Public().ID[:16]+".pub")
	if err := os.WriteFile(added, append(pub[:len(pub):len(pub)], "scope base\n"...), 0o644); err != nil {
		t.Fatal(err)
	}
	for id, sig := range r.Signatures {
		if strings.HasPrefix(id, SignedImage) {
			if err := os.WriteFile(image, sig, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	keys, err := LoadTrustedKeys(st.Keys, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadImage(st.Images, "base", false, keys); err != nil {
		t.Errorf("the image with the new signature: %v", err)
	}
	if _, err := s.loadVaultBootImage("base", older, keys); err != nil {
		t.Errorf("the build with the old signature: %v", err)
	}

	if err := st.Replace(replacement(t, st, key, pub)); err != nil {
		t.Fatal(err)
	}
	checkReplaced(t, s, st, older, key.Public())
}

// The file of the Scuro releases names their key. Another key in it would make
// every image of that key look like a release.
func TestReplaceKeyLeavesTheReleaseKey(t *testing.T) {
	_, st, _ := signedHost(t)
	key, pub := keyPair(t)
	release := filepath.Join(st.Keys, helperipc.ReleaseKeyFile)
	if err := os.Rename(filepath.Join(st.Keys, "local-alex.pub"), release); err != nil {
		t.Fatal(err)
	}
	if err := st.Replace(replacement(t, st, key, pub)); err == nil || !strings.Contains(err.Error(), "the key of the Scuro releases") {
		t.Fatalf("got %v", err)
	}
	if k, err := imagesig.ReadPublicFile(release); err != nil || k.ID != testKey.pub.ID {
		t.Fatalf("the release key is now %s, %v", k.ID, err)
	}
	if use, err := st.Uses(key.Public().ID); err != nil || len(use.Grants)+len(use.Items) != 0 {
		t.Fatalf("the new key has %+v, %v", use, err)
	}
}
