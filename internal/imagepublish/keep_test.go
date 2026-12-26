package imagepublish

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"scuro/internal/imagework"
)

func keepBundle(t *testing.T) ([]byte, string) {
	t.Helper()
	manifest := `{"kernel":"vmlinuz","root":"root.raw"}`
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, f := range [][2]string{{"manifest.json", manifest}, {"manifest.sig", "sig"}, {"vmlinuz", "kernel"}, {"root.raw", "root"}} {
		if err := tw.WriteHeader(&tar.Header{Name: f[0], Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(f[1]))}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(f[1]))
	}
	tw.Close()
	return b.Bytes(), fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(manifest)))
}

func TestKeepStoresAVerifiedBuildAsAPin(t *testing.T) {
	images := filepath.Join(t.TempDir(), "images")
	bundle, digest := keepBundle(t)
	verify := func(dir string) (string, error) {
		data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
		return fmt.Sprintf("sha256:%x", sha256.Sum256(data)), err
	}
	path, err := Keep(images, "base", digest, false, bytes.NewReader(bundle), verify)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(path) != filepath.Join(images, ".pins") {
		t.Fatalf("kept at %s", path)
	}
	for _, name := range []string{"manifest.json", "manifest.sig", "vmlinuz", "root.raw"} {
		if st, err := os.Stat(filepath.Join(path, name)); err != nil || st.Mode().Perm() != 0o644 {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(images, "base")); !os.IsNotExist(err) {
		t.Fatal("keeping a build installed it")
	}

	// A sweep keeps it while something (a vault) refers to its digest, and
	// reclaims it once nothing does.
	needed := true
	keep := func(r imagework.Record) string {
		if needed && r.Digest == digest {
			return "image is required by an encrypted vault"
		}
		return ""
	}
	if res, err := imagework.Recover(filepath.Join(images, ".pins"), imagework.Pin, "base", false, keep); err != nil || len(res) != 1 || res[0].State != "retained" {
		t.Fatalf("while needed: %+v %v", res, err)
	}
	needed = false
	if res, err := imagework.Recover(filepath.Join(images, ".pins"), imagework.Pin, "base", false, keep); err != nil || len(res) != 1 || res[0].State != "removed" {
		t.Fatalf("when no longer needed: %+v %v", res, err)
	}

	// Refusals leave nothing behind.
	for name, c := range map[string]struct {
		digest string
		data   []byte
		verify func(string) (string, error)
	}{
		"other build":   {"sha256:" + fmt.Sprintf("%064x", 1), bundle, verify},
		"bad signature": {digest, bundle, func(string) (string, error) { return "", errors.New("not signed by a trusted key") }},
		"truncated":     {digest, bundle[:600], verify},
	} {
		if _, err := Keep(images, "base", c.digest, false, bytes.NewReader(c.data), c.verify); err == nil {
			t.Errorf("%s: kept", name)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(images, ".pins", "vm-*")); len(left) != 0 {
		t.Fatalf("refused bundles left work behind: %v", left)
	}
}
