package imagetransfer

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func writeBuild(t *testing.T, dir, manifest string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"manifest.json": manifest, "manifest.sig": "sig", "vmlinuz": "kernel", "root.raw": "root"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return manifestDigest([]byte(manifest))
}

func TestVaultImageBundle(t *testing.T) {
	images := filepath.Join(t.TempDir(), "images")
	newer := writeBuild(t, filepath.Join(images, "base"), `{"release":2}`)
	older := writeBuild(t, filepath.Join(images, ".pins", "vm-1234"), `{"release":1}`)

	// The build is found whether it is the installed one or a kept one.
	if dir, err := findBuild(images, "base", newer); err != nil || dir != filepath.Join(images, "base") {
		t.Fatalf("installed: %s %v", dir, err)
	}
	dir, err := findBuild(images, "base", older)
	if err != nil || dir != filepath.Join(images, ".pins", "vm-1234") {
		t.Fatalf("kept: %s %v", dir, err)
	}
	if _, err := findBuild(images, "base", manifestDigest([]byte("x"))); err == nil {
		t.Fatal("found a build that is not there")
	}

	out := filepath.Join(t.TempDir(), "backup.image")
	if err := saveBundle(dir, older, out); err != nil {
		t.Fatal(err)
	}
	if got, err := bundleDigest(out); err != nil || got != older {
		t.Fatalf("saved bundle: %s %v", got, err)
	}
	if err := saveBundle(dir, older, out); err == nil {
		t.Fatal("an existing image file was overwritten")
	}
	if err := saveBundle(dir, newer, out+".2"); err == nil {
		t.Fatal("a bundle with another digest than asked for was saved")
	}
	if _, err := os.Stat(out + ".2"); !os.IsNotExist(err) {
		t.Fatal("a refused save left a file")
	}
	// Another build under the same name does not mix with the one being saved.
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	before, err := signed(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir, dir+".old"); err != nil {
		t.Fatal(err)
	}
	writeBuild(t, dir, `{"release":3}`)
	if after, err := signed(root); err != nil || after != before {
		t.Fatalf("the pinned build changed: %q %v", after, err)
	}
	if err := errors.Join(os.RemoveAll(dir), os.Rename(dir+".old", dir), os.WriteFile(filepath.Join(dir, "manifest.sig"), []byte("other"), 0o644)); err != nil {
		t.Fatal(err)
	}
	if after, err := signed(root); err != nil || after == before {
		t.Fatalf("a new signature was not seen: %v", err)
	}
	if _, err := bundleDigest(filepath.Join(dir, "manifest.json")); err == nil {
		t.Fatal("a non-bundle was accepted")
	}

	if os.Geteuid() == 0 {
		return // the remaining checks are for the ordinary user path
	}
	// Already installed: nothing to do, and no sudo.
	if how, err := restoreVaultImage(context.Background(), "base", newer, out, images, "/nonexistent"); err == nil || how != "" {
		t.Fatalf("a bundle of another build was accepted: %s %v", how, err)
	}
	bundle2 := filepath.Join(t.TempDir(), "newer.image")
	if err := saveBundle(filepath.Join(images, "base"), newer, bundle2); err != nil {
		t.Fatal(err)
	}
	if how, err := restoreVaultImage(context.Background(), "base", newer, bundle2, images, "/nonexistent"); err != nil || how != VaultImagePresent {
		t.Fatalf("already installed: %s %v", how, err)
	}
}
