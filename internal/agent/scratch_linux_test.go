package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"scuro/internal/mkext4"
)

// The kernel must accept the scratch mount options on a disk from the image's
// own mkfs.ext4 and on one from the built-in formatter, which has no journal.
func TestMountScratchOptions(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	formats := map[string]func(t *testing.T, dev string){
		"built-in": func(t *testing.T, dev string) {
			f, err := os.OpenFile(dev, os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if err := mkext4.Make(f, mkext4.Options{UID: 1000, GID: 1000}); err != nil {
				t.Fatal(err)
			}
			if err := f.Sync(); err != nil {
				t.Fatal(err)
			}
		},
		"mkfs.ext4": func(t *testing.T, dev string) {
			if _, err := os.Stat(mkfsPath); err != nil {
				t.Skip("no " + mkfsPath)
			}
			if out, err := exec.Command(mkfsPath, "-q", "-F", "-b", "4096", "-m", "0", dev).CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
		},
	}
	for name, format := range formats {
		t.Run(name, func(t *testing.T) {
			img := filepath.Join(t.TempDir(), "disk")
			if err := os.WriteFile(img, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Truncate(img, 128<<20); err != nil {
				t.Fatal(err)
			}
			out, err := exec.Command("losetup", "-f", "--show", img).CombinedOutput()
			if err != nil {
				t.Skipf("no loop device: %v: %s", err, out)
			}
			dev := strings.TrimSpace(string(out))
			t.Cleanup(func() { exec.Command("losetup", "-d", dev).Run() })
			format(t, dev)
			mnt := t.TempDir()
			// Without options first, so that a host that cannot mount ext4 skips.
			if err := syscall.Mount(dev, mnt, "ext4", 0, ""); err != nil {
				t.Skipf("cannot mount ext4 here: %v", err)
			}
			if err := syscall.Unmount(mnt, 0); err != nil {
				t.Fatal(err)
			}
			if err := mountScratch(dev, mnt); err != nil {
				t.Fatal(err)
			}
			werr := os.WriteFile(filepath.Join(mnt, "file"), []byte("data"), 0o600)
			if err := syscall.Unmount(mnt, 0); err != nil {
				t.Fatal(err)
			}
			if werr != nil {
				t.Fatal(werr)
			}
		})
	}
}
