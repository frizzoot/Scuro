package agent

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"syscall"

	"scuro/internal/workload"
)

type writableOps struct {
	mount   func(string, string, string, uintptr, string) error
	unmount func(string, int) error
	chown   func(string, int, int) error
}

// MountWritablePaths seeds explicit application directories onto fresh scratch.
// All sources are read-only image directories. This runs before the workload,
// and before secrets and mutable user volumes are installed in the guest.
func MountWritablePaths(w *workload.File) error {
	if len(w.WritablePaths) == 0 {
		return nil
	}
	if _, err := FindBySerial("scuro-scratch"); err != nil {
		return fmt.Errorf("writable paths require a scratch disk: %w", err)
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs("/scratch", &st); err != nil {
		return err
	}
	if st.Type != 0xef53 {
		return errors.New("writable paths require mounted ext4 scratch")
	}
	return mountWritablePaths("/", w, writableOps{syscall.Mount, syscall.Unmount, os.Lchown})
}

func mountWritablePaths(root string, w *workload.File, ops writableOps) (err error) {
	if err := w.Validate(); err != nil {
		return err
	}
	guest, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer guest.Close()
	// Root-only parent protects seeding and avoids trusting publisher-created
	// state. Scratch is fresh, so any pre-existing entry is an error.
	base := filepath.Join(root, "scratch", ".scuro-writable")
	if err := os.Mkdir(base, 0o700); err != nil {
		return err
	}
	var mounted []string
	defer func() {
		if err != nil {
			for i := len(mounted) - 1; i >= 0; i-- {
				ops.unmount(mounted[i], 0)
			}
		}
	}()
	for i, p := range w.WritablePaths {
		rel := p[1:]
		// Reject links in every target component, even if they point inside
		// the guest: a mount must never reach a protected path through an alias.
		current := ""
		for _, part := range splitGuestPath(rel) {
			current = path.Join(current, part)
			fi, e := guest.Lstat(current)
			if e != nil {
				return e
			}
			if !fi.IsDir() {
				return fmt.Errorf("writable target %s is not a real directory", current)
			}
		}
		dest := filepath.Join(base, fmt.Sprintf("%d", i))
		if err := copyWritableSeed(guest, rel, dest, ops.chown); err != nil {
			return fmt.Errorf("seed %s: %w", p, err)
		}
		fi, err := guest.Stat(rel)
		if err != nil {
			return err
		}
		if err := ops.chown(dest, w.UID, w.GID); err != nil {
			return err
		}
		if err := os.Chmod(dest, fi.Mode().Perm()|0o700|fi.Mode()&fs.ModeSticky); err != nil {
			return err
		}
		target := filepath.Join(root, rel)
		if err := ops.mount(dest, target, "", syscall.MS_BIND, ""); err != nil {
			return fmt.Errorf("bind %s: %w", p, err)
		}
		mounted = append(mounted, target)
		if err := ops.mount("", target, "", syscall.MS_BIND|syscall.MS_REMOUNT|nosuidNodevNoexec, ""); err != nil {
			return fmt.Errorf("restrict %s: %w", p, err)
		}
		Logf("writable path %s copied to the scratch disk (nosuid,nodev,noexec)", p)
	}
	return nil
}

func splitGuestPath(p string) []string {
	// Validated clean absolute paths reach this function, stripped of '/'.
	var parts []string
	for p != "" && p != "." {
		parts = append([]string{path.Base(p)}, parts...)
		p = path.Dir(p)
	}
	return parts
}

func copyWritableSeed(root *os.Root, source, dest string, chown func(string, int, int) error) error {
	inodes := map[[2]uint64]string{}
	var copyEntry func(string, string) error
	copyEntry = func(src, dst string) error {
		fi, err := root.Lstat(src)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return errors.New("cannot read seed ownership")
		}
		mode := fi.Mode().Perm() | fi.Mode()&fs.ModeSticky
		switch {
		case fi.IsDir():
			if err := os.Mkdir(dst, 0o700); err != nil {
				return err
			}
			d, err := root.Open(src)
			if err != nil {
				return err
			}
			entries, err := d.ReadDir(-1)
			err = errors.Join(err, d.Close())
			if err != nil {
				return err
			}
			for _, e := range entries {
				if err := copyEntry(path.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil {
					return err
				}
			}
		case fi.Mode()&os.ModeSymlink != 0:
			parent, err := root.Open(path.Dir(src))
			if err != nil {
				return err
			}
			link, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d/%s", parent.Fd(), path.Base(src)))
			err = errors.Join(err, parent.Close())
			if err != nil {
				return err
			}
			if err := os.Symlink(link, dst); err != nil {
				return err
			}
			return chown(dst, int(st.Uid), int(st.Gid))
		case fi.Mode().IsRegular():
			key := [2]uint64{uint64(st.Dev), st.Ino}
			if first, ok := inodes[key]; ok {
				return os.Link(first, dst)
			}
			in, err := root.Open(src)
			if err != nil {
				return err
			}
			out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
			if err != nil {
				in.Close()
				return err
			}
			_, err = io.Copy(out, in)
			err = errors.Join(err, in.Close(), out.Close())
			if err != nil {
				return err
			}
			inodes[key] = dst
		default:
			return fmt.Errorf("unsupported seed file %s", src)
		}
		if err := chown(dst, int(st.Uid), int(st.Gid)); err != nil {
			return err
		}
		return os.Chmod(dst, mode)
	}
	return copyEntry(source, dest)
}
