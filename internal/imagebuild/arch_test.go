package imagebuild

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/arch"
)

// The images and backups in these tests are for x86-64. A test for ARM says
// so itself.
func TestMain(m *testing.M) {
	arch.SetHost("amd64")
	os.Exit(m.Run())
}

// Only an ARM image has the field: alpha 1 reads the others.
func TestManifestNamesOnlyARM(t *testing.T) {
	build := func() string {
		root, kernel := newTree(t)
		b := &Builder{Root: root, Run: &fakeRunner{t: t, root: root}, Sign: fakeSign}
		if err := b.Build(&Spec{Name: "demo", Kernel: kernel}); err != nil {
			t.Fatal(err)
		}
		m, err := os.ReadFile(filepath.Join(root, "build/images/demo/manifest.json"))
		if err != nil {
			t.Fatal(err)
		}
		return string(m)
	}
	if m := build(); strings.Contains(m, "architecture") {
		t.Errorf("x86-64: %s", m)
	}
	t.Cleanup(arch.SetHost("arm64"))
	if m := build(); !strings.Contains(m, `"architecture": "arm64",`) {
		t.Errorf("ARM: %s", m)
	}
}

// Debian keeps the loader of ARM in lib, and has no lib64 there.
func TestStageMkfsOnARM(t *testing.T) {
	dir, stage := t.TempDir(), t.TempDir()
	const libs = "usr/lib/aarch64-linux-gnu/"
	for name, data := range map[string]string{
		"usr/sbin/mke2fs": "m", "etc/mke2fs.conf": "c", libs + "ld-linux-aarch64.so.1": "l", libs + "libc.so.6": "s",
		"usr/lib/os-release": "no library",
	} {
		if err := writeStaged(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const loader = "usr/lib/ld-linux-aarch64.so.1"
	if err := os.Symlink("aarch64-linux-gnu/ld-linux-aarch64.so.1", filepath.Join(dir, loader)); err != nil {
		t.Fatal(err)
	}
	if err := stageMkfs(dir, stage, debianLayouts["arm64"]); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{loader: "l", libs + "libc.so.6": "s", "usr/sbin/mkfs.ext4": "m"} {
		if b, err := os.ReadFile(filepath.Join(stage, name)); err != nil || string(b) != want {
			t.Errorf("%s: %q, %v", name, b, err)
		}
	}
	for _, name := range []string{"usr/lib64", "usr/lib/os-release"} {
		if _, err := os.Lstat(filepath.Join(stage, name)); err == nil {
			t.Errorf("%s is in the image", name)
		}
	}
	if err := stageMkfs(dir, t.TempDir(), debianLayouts["amd64"]); err == nil {
		t.Error("ARM packages in an x86-64 image")
	}
}
