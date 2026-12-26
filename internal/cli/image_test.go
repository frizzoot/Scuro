package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/helper"
)

// TestImageSignRoundTrip signs a version 1 manifest the way the image
// builder does and checks that the helper accepts the result.
func TestImageSignRoundTrip(t *testing.T) {
	keys := filepath.Join(t.TempDir(), "keys")
	var out, errb bytes.Buffer
	if rc := run([]string{"image", "keygen", "-dir", keys}, &out, &errb); rc != 0 {
		t.Fatalf("keygen rc=%d %s", rc, errb.String())
	}
	if fi, _ := os.Stat(filepath.Join(keys, keyFile)); fi == nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode: %v", fi)
	}
	if rc := run([]string{"image", "keygen", "-dir", keys}, &out, &errb); rc == 0 {
		t.Fatal("keygen replaced an existing key")
	}

	images := t.TempDir()
	os.Chmod(images, 0o755)
	img := filepath.Join(images, "base")
	os.Mkdir(img, 0o755)
	os.WriteFile(filepath.Join(img, "vmlinuz"), []byte("kernel"), 0o644)
	os.WriteFile(filepath.Join(img, "root.raw"), []byte("root"), 0o644)
	os.WriteFile(filepath.Join(img, "manifest.json"), []byte(`{"version":1,"tier":"native","kernel":"vmlinuz","root":"root.raw","inventory_sha256":"`+strings.Repeat("ab", 32)+`",
 "verity":{"data_blocks":1,"root_hash":"abab","salt":"-"}}`), 0o644)

	key := filepath.Join(keys, keyFile)
	// Point the release lookup at test dirs, not the host's.
	minDir := t.TempDir()
	sign := []string{"image", "sign", "-key", key, "-name", "base", "-images", images, "-min-release", minDir, "-dir", img}
	if rc := run(sign, &out, &errb); rc != 0 {
		t.Fatalf("sign rc=%d %s", rc, errb.String())
	}
	trusted, err := helper.LoadTrustedKeys(keys, false)
	if err != nil {
		t.Fatal(err)
	}
	first, err := helper.LoadImage(images, "base", false, trusted)
	if err != nil {
		t.Fatalf("helper rejected a signed image: %v", err)
	}
	if first.Release != 1 {
		t.Errorf("first release %d, want 1", first.Release)
	}
	if first.InventorySHA256 != strings.Repeat("ab", 32) {
		t.Fatal("signing dropped inventory identity")
	}
	oldManifest, _ := os.ReadFile(filepath.Join(img, "manifest.json"))
	oldSig, _ := os.ReadFile(filepath.Join(img, "manifest.sig"))

	// The helper has since used release 4: the next signature goes above it.
	os.WriteFile(filepath.Join(minDir, "base"), []byte("4\n"), 0o644)
	if rc := run(sign, &out, &errb); rc != 0 {
		t.Fatalf("re-sign rc=%d %s", rc, errb.String())
	}
	again, err := helper.LoadImage(images, "base", false, trusted)
	if err != nil {
		t.Fatalf("after re-sign: %v", err)
	}
	if again.Release != 5 {
		t.Errorf("re-signed release %d, want 5", again.Release)
	}
	if again.InventorySHA256 != first.InventorySHA256 {
		t.Fatal("re-signing changed inventory identity")
	}
	if err := helper.RollbackCheck("base", again.Release, 5, "", false); err != nil {
		t.Errorf("new release refused: %v", err)
	}
	// Putting the old, validly signed manifest back is caught as a rollback.
	os.WriteFile(filepath.Join(img, "manifest.json"), oldManifest, 0o644)
	os.WriteFile(filepath.Join(img, "manifest.sig"), oldSig, 0o644)
	old, err := helper.LoadImage(images, "base", false, trusted)
	if err != nil {
		t.Fatal(err)
	}
	if helper.RollbackCheck("base", old.Release, 5, "", false) == nil {
		t.Error("replayed old release accepted")
	}

	// An explicit release is used as given.
	if rc := run([]string{"image", "sign", "-key", key, "-name", "base", "-release", "40", "-dir", img}, &out, &errb); rc != 0 {
		t.Fatalf("sign -release rc=%d %s", rc, errb.String())
	}
	if im, _ := helper.LoadImage(images, "base", false, trusted); im == nil || im.Release != 40 {
		t.Errorf("explicit release: %+v", im)
	}

	errb.Reset()
	if rc := run([]string{"image", "sign", "-key", key, "-name", "../x", "-dir", img}, &out, &errb); rc == 0 || !strings.Contains(errb.String(), "Bad image name") {
		t.Errorf("bad name: rc=%d %s", rc, errb.String())
	}
}

// The CLI repeats these instead of linking the privileged helper package.
func TestManifestConstantsMatchHelper(t *testing.T) {
	if manifestVersion != helper.ManifestVersion || maxRelease != helper.MaxRelease {
		t.Fatal("internal/cli manifest constants drifted from internal/helper")
	}
}
