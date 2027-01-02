package agent

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"

	"scuro/internal/workload"
)

func writableFixture(t *testing.T) (string, *workload.File) {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"scratch", "app/data/sub"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "app/data/sub/file"), []byte("seed"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(root, "app/data/outside")); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(root, "app/data/sub/file"), filepath.Join(root, "app/data/linked")); err != nil {
		t.Fatal(err)
	}
	return root, &workload.File{Argv: []string{"/bin/true"}, UID: 1234, GID: 2345, WritablePaths: []string{"/app/data"}}
}

func TestWritableSeedAndMountRestrictions(t *testing.T) {
	root, w := writableFixture(t)
	var flags []uintptr
	var owner [2]int
	ops := writableOps{mount: func(_, _, _ string, f uintptr, _ string) error { flags = append(flags, f); return nil }, unmount: func(string, int) error { t.Fatal("unmounted on success"); return nil }, chown: func(p string, u, g int) error {
		if filepath.Base(p) == "0" {
			owner = [2]int{u, g}
		}
		return nil
	}}
	if err := mountWritablePaths(root, w, ops); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(flags, []uintptr{syscall.MS_BIND, syscall.MS_BIND | syscall.MS_REMOUNT | nosuidNodevNoexec}) {
		t.Fatalf("mount flags: %v", flags)
	}
	dest := filepath.Join(root, "scratch/.scuro-writable/0")
	if owner != [2]int{1234, 2345} {
		t.Fatalf("mapped root owner: %v", owner)
	}
	b, err := os.ReadFile(filepath.Join(dest, "sub/file"))
	if err != nil || string(b) != "seed" {
		t.Fatalf("seed: %q %v", b, err)
	}
	link, err := os.Readlink(filepath.Join(dest, "outside"))
	if err != nil || link != "/etc/passwd" {
		t.Fatalf("link was followed: %q %v", link, err)
	}
	a, _ := os.Stat(filepath.Join(dest, "sub/file"))
	bfi, _ := os.Stat(filepath.Join(dest, "linked"))
	if !os.SameFile(a, bfi) {
		t.Fatal("hardlink not preserved")
	}
	if err := os.WriteFile(filepath.Join(dest, "sub/file"), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	original, _ := os.ReadFile(filepath.Join(root, "app/data/sub/file"))
	if string(original) != "seed" {
		t.Fatal("copy-up changed image data")
	}
}

func TestWritableMountFailureRollsBack(t *testing.T) {
	root, w := writableFixture(t)
	mounted, unmounted := 0, 0
	ops := writableOps{mount: func(_, _, _ string, _ uintptr, _ string) error {
		mounted++
		if mounted == 2 {
			return errors.New("remount failed")
		}
		return nil
	}, unmount: func(string, int) error { unmounted++; return nil }, chown: func(string, int, int) error { return nil }}
	if err := mountWritablePaths(root, w, ops); err == nil || unmounted != 1 {
		t.Fatalf("failure=%v rollback=%d", err, unmounted)
	}
}

func TestWritableTargetCannotFollowSymlink(t *testing.T) {
	root, w := writableFixture(t)
	if err := os.Symlink("/run", filepath.Join(root, "app/alias")); err != nil {
		t.Fatal(err)
	}
	w.WritablePaths = []string{"/app/alias"}
	ops := writableOps{mount: func(_, _, _ string, _ uintptr, _ string) error { t.Fatal("mounted through alias"); return nil }, unmount: func(string, int) error { return nil }, chown: func(string, int, int) error { return nil }}
	if err := mountWritablePaths(root, w, ops); err == nil {
		t.Fatal("accepted target symlink")
	}
}
