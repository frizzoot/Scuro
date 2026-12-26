//go:build linux

package guestinstall

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeHost plays losetup, mount and umount: mount fills the directory with a
// small Linux root.
type fakeHost struct {
	calls     []string
	mountFail bool
	fsType    string
	mounts    []string
	attached  []string
}

func (h *fakeHost) run(name string, args ...string) ([]byte, error) {
	h.calls = append(h.calls, name)
	switch name {
	case "losetup":
		if args[0] == "-d" {
			return nil, nil
		}
		for _, a := range args {
			if a == "--partscan" || a == "-P" {
				return nil, errors.New("the kernel must not parse the partition table")
			}
		}
		h.attached = append(h.attached, strings.Join(args, " "))
		return []byte("/dev/loop99\n"), nil
	case "blkid":
		if h.fsType != "" {
			return []byte(h.fsType + "\n"), nil
		}
		return []byte("ext4\n"), nil
	case "mount":
		h.mounts = append(h.mounts, strings.Join(args, " "))
		if args[0] == "-o" {
			return nil, nil
		}
		if h.mountFail {
			return []byte("mount: unknown filesystem type 'LVM2_member'\nmore"), errors.New("exit 32")
		}
		mnt := args[len(args)-1]
		os.MkdirAll(filepath.Join(mnt, "etc"), 0o755)
		os.WriteFile(filepath.Join(mnt, "etc/os-release"), []byte("ID=x\n"), 0o644)
	case "umount":
		mnt := args[len(args)-1]
		ents, _ := os.ReadDir(mnt)
		for _, e := range ents {
			os.RemoveAll(filepath.Join(mnt, e.Name()))
		}
	}
	return nil, nil
}

// blankDisk is a disk file with no partition table.
func blankDisk(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "disk.raw")
	if err := os.WriteFile(path, make([]byte, 64*1024), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestEditDiskOrderAndCleanup(t *testing.T) {
	h := &fakeHost{}
	var seen string
	err := editDisk(h.run, blankDisk(t), func(root string) error {
		seen = root
		if _, err := os.Stat(filepath.Join(root, "etc/os-release")); err != nil {
			t.Error(err)
		}
		return errors.New("boom")
	})
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("err = %v", err)
	}
	if got := strings.Join(h.calls, " "); got != "losetup blkid mount mount sync umount losetup" {
		t.Errorf("calls = %s", got)
	}
	if _, err := os.Stat(seen); err == nil {
		t.Error("mount point left behind")
	}
}

func TestEditDiskNoRoot(t *testing.T) {
	h := &fakeHost{mountFail: true}
	err := editDisk(h.run, blankDisk(t), func(string) error { t.Fatal("fn called"); return nil })
	if err == nil || !strings.Contains(err.Error(), "LVM2_member") || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("err = %v", err)
	}
	if h.calls[len(h.calls)-1] != "losetup" {
		t.Errorf("disk not detached: %v", h.calls)
	}
}

func TestEditDiskFSAllowlist(t *testing.T) {
	h := &fakeHost{fsType: "vfat"}
	called := false
	err := editDisk(h.run, blankDisk(t), func(string) error { called = true; return nil })
	if err == nil || called || !strings.Contains(err.Error(), "vfat is not allowed") {
		t.Fatalf("vfat must be refused: %v", err)
	}
	if len(h.mounts) != 0 {
		t.Fatalf("nothing may be mounted: %v", h.mounts)
	}
}

func TestEditDiskReadOnlyFirst(t *testing.T) {
	h := &fakeHost{}
	if err := editDisk(h.run, blankDisk(t), func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if len(h.mounts) < 2 || !strings.HasPrefix(h.mounts[0], "-t ext4 -o ro,") || !strings.HasPrefix(h.mounts[1], "-o remount,rw,nodev,nosuid,noexec ") {
		t.Fatalf("mounts: %v", h.mounts)
	}
}
