//go:build linux

package guestinstall

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// Cmd runs a program and returns its combined output. Tests replace it.
type Cmd func(name string, args ...string) ([]byte, error)

func execCmd(name string, args ...string) ([]byte, error) {
	return exec.Command(name, args...).CombinedOutput()
}

// EditDisk attaches a raw disk image file, mounts the Linux root file system
// it holds and calls fn with the directory, then flushes and detaches it again.
// It must run as root. The mounts are nodev, nosuid and noexec, and nothing in
// the image is run. Only ext4, xfs and btrfs are mounted, read-only until a
// root is found; anything else (LVM, LUKS, ZFS, vfat...) is skipped. The
// partition table is read in user space (see ReadPartitions), so the host
// kernel never parses it.
//
// The host kernel still parses the guest's file system, so only edit disks you
// already trust to be on this machine. Doing the edit in a throwaway microVM
// instead is a planned follow-up (docs/import.md).
func EditDisk(file string, fn func(root string) error) error {
	if os.Geteuid() != 0 {
		return errors.New("editing a disk needs root")
	}
	return editDisk(execCmd, file, fn)
}

func editDisk(run Cmd, file string, fn func(root string) error) error {
	parts, err := readDiskPartitions(file)
	if err != nil {
		return err
	}
	var tried []string
	for _, part := range parts {
		dev, detach, aerr := attach(run, file, part)
		if aerr != nil {
			return aerr
		}
		root, unmount, merr := mountRoot(run, dev)
		if merr != nil {
			tried = append(tried, fmt.Sprintf("partition %d: %v", part.Number, merr))
			if derr := detach(); derr != nil {
				return derr
			}
			continue
		}
		ferr := fn(root)
		run("sync")
		return errors.Join(ferr, unmount(), detach())
	}
	msg := "no Linux root file system found on the disk"
	if len(tried) > 0 {
		msg += " (" + strings.Join(tried, "; ") + ")"
	}
	return errors.New(msg + ". LVM, LUKS and Windows disks are not supported")
}

func readDiskPartitions(file string) ([]Partition, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", file)
	}
	return ReadPartitions(f, st.Size())
}

// attach makes a loop device for one partition. Without --partscan the kernel
// does not read the partition table, and the device covers only that range.
func attach(run Cmd, file string, p Partition) (dev string, detach func() error, err error) {
	args := []string{"--find", "--show"}
	if p.Size > 0 {
		args = append(args, "--offset", strconv.FormatInt(p.Offset, 10), "--sizelimit", strconv.FormatInt(p.Size, 10))
	}
	out, err := run("losetup", append(args, "--", file)...)
	if err != nil {
		return "", nil, fmt.Errorf("losetup: %w: %s", err, strings.TrimSpace(string(out)))
	}
	dev = strings.TrimSpace(string(out))
	return dev, func() error {
		if o, derr := run("losetup", "-d", dev); derr != nil {
			return fmt.Errorf("could not detach %s: %w: %s", dev, derr, strings.TrimSpace(string(o)))
		}
		return nil
	}, nil
}

// allowedFS are the only file systems the host kernel is asked to parse. Anything
// else (vfat boot partitions, swap, LVM, exotic types) is skipped, never mounted.
var allowedFS = map[string]bool{"ext4": true, "xfs": true, "btrfs": true}

// mountRoot mounts dev and reports the directory holding a Linux root, which
// is the mount itself, or its "root" subvolume (Fedora's btrfs layout). The
// type is read in user space first and must be on the allowlist. The mount is
// read-only until it is known to hold a root, then it is made writable.
func mountRoot(run Cmd, dev string) (root string, unmount func() error, err error) {
	o, berr := run("blkid", "-o", "value", "-s", "TYPE", "--", dev)
	typ := strings.TrimSpace(string(o))
	if berr != nil || typ == "" {
		return "", nil, errors.New("file system not recognised")
	}
	if !allowedFS[typ] {
		return "", nil, fmt.Errorf("%s is not allowed (only ext4, xfs and btrfs are mounted)", typ)
	}
	mnt, err := os.MkdirTemp("", "scuro-disk-")
	if err != nil {
		return "", nil, err
	}
	if o, err := run("mount", "-t", typ, "-o", "ro,nodev,nosuid,noexec", "--", dev, mnt); err != nil {
		os.Remove(mnt)
		return "", nil, fmt.Errorf("%s", firstLine(string(o), err))
	}
	unmount = func() error {
		o, err := run("umount", mnt)
		if err != nil {
			return fmt.Errorf("could not unmount %s: %w: %s", mnt, err, strings.TrimSpace(string(o)))
		}
		return os.Remove(mnt)
	}
	for _, sub := range []string{"", "root"} {
		dir := filepath.Join(mnt, sub)
		if sub != "" {
			// A symlink here would lead out of the image.
			if st, err := os.Lstat(dir); err != nil || !st.IsDir() {
				continue
			}
		}
		if isLinuxRoot(dir) {
			if o, err := run("mount", "-o", "remount,rw,nodev,nosuid,noexec", "--", mnt); err != nil {
				unmount()
				return "", nil, fmt.Errorf("%s", firstLine(string(o), err))
			}
			return dir, unmount, nil
		}
	}
	unmount()
	return "", nil, errors.New("no /etc/os-release")
}

func isLinuxRoot(dir string) bool {
	f, err := openFS(dir)
	if err != nil {
		return false
	}
	defer f.close()
	return f.lexists("etc/os-release") || f.lexists("usr/lib/os-release")
}

func firstLine(out string, err error) string {
	out = strings.TrimSpace(out)
	if out == "" {
		return err.Error()
	}
	l, _, _ := strings.Cut(out, "\n")
	return l
}
