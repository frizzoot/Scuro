package imagework

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/imagesig"
)

// Two images can have the same manifest. The search does not depend on which of
// their kept builds comes first, and never gives a build without a signature for
// the name.
func TestSignedBuild(t *testing.T) {
	pubFile, privFile, err := imagesig.Generate()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := imagesig.ParsePublic(pubFile)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := imagesig.ParsePrivate(privFile)
	if err != nil {
		t.Fatal(err)
	}
	keys := []imagesig.PublicKey{pub}
	manifest := []byte(`{"release":1}`)
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256(manifest))
	images := t.TempDir()
	build := func(dir, signedFor string) string {
		t.Helper()
		path := filepath.Join(images, dir)
		sig := []byte("damaged")
		if signedFor != "" {
			sig = imagesig.Sign(priv, signedFor, manifest)
		}
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
		for name, data := range map[string][]byte{"manifest.json": manifest, "manifest.sig": sig} {
			if err := os.WriteFile(filepath.Join(path, name), data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}
	find := func(name, want string) {
		t.Helper()
		dir, data, err := SignedBuild(images, name, digest, keys)
		if err != nil || dir != want || string(data) != string(manifest) {
			t.Errorf("%s: found %s, want %s: %v", name, dir, want, err)
		}
	}
	refuse := func(name, digest, why string, keys []imagesig.PublicKey) {
		t.Helper()
		if dir, _, err := SignedBuild(images, name, digest, keys); err == nil || !strings.Contains(err.Error(), why) {
			t.Errorf("%s: %s, %v", name, dir, err)
		}
	}

	build(".pins/vm-1", "")
	other := build(".pins/vm-2", "other")
	refuse("base", digest, "signature", keys)
	kept := build(".pins/vm-3", "base")
	find("base", kept)
	find("other", other)
	os.RemoveAll(other)
	other = build(".pins/vm-4", "other")
	find("base", kept)
	find("other", other)
	find("base", kept)
	installed := build("base", "base")
	find("base", installed)
	refuse("base", digest, "no trusted image keys", nil)
	refuse("base", "sha256:"+strings.Repeat("0", 64), "not on this host", keys)
	refuse("../base", digest, "invalid image name", keys)
}
