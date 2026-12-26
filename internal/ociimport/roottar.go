package ociimport

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// MakeReadable opens staging permissions for the builder's own account, without
// changing the guest metadata. It must only be used on a private staging tree.
func (s *Stats) MakeReadable(root string) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		mode := fi.Mode()
		if d.IsDir() {
			mode |= 0o700
		} else {
			mode |= 0o400
		}
		return os.Chmod(p, mode)
	})
}

// WriteRootTar serializes the final sanitized tree with original guest owners.
// No host chown, image program execution, or privileged archive extraction is
// involved. Added files default to root; Scuro control files always belong to root.
func WriteRootTar(root string, metadata map[string]Entry, out io.Writer) error {
	guest, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer guest.Close()
	tw := tar.NewWriter(out)
	inodes := map[[2]uint64]string{}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		fi, err := guest.Lstat(rel)
		if err != nil {
			return err
		}
		var target string
		if fi.Mode()&os.ModeSymlink != 0 {
			// WalkDir never descends links; parents are private and stable.
			target, err = os.Readlink(p)
			if err != nil {
				return err
			}
		}
		h, err := tar.FileInfoHeader(fi, target)
		if err != nil {
			return err
		}
		h.Name = filepath.ToSlash(rel)
		h.Uid, h.Gid, h.Uname, h.Gname = 0, 0, "", ""
		if m, ok := metadata[h.Name]; ok {
			h.Uid, h.Gid, h.Mode = m.UID, m.GID, int64(m.Mode.Perm())
			if m.Mode&fs.ModeSticky != 0 {
				h.Mode |= 0o1000
			}
		}
		switch h.Name {
		case "etc/scuro":
			h.Uid, h.Gid, h.Mode = 0, 0, 0o700
		case "usr/lib/scuro", "usr/lib/scuro/agent":
			h.Uid, h.Gid, h.Mode = 0, 0, 0o755
		case "etc/scuro/workload.json":
			h.Uid, h.Gid, h.Mode = 0, 0, 0o644
		}
		h.ModTime, h.AccessTime, h.ChangeTime = time.Unix(0, 0), time.Time{}, time.Time{}
		h.Format = tar.FormatPAX
		if fi.Mode().IsRegular() {
			st, ok := fi.Sys().(*syscall.Stat_t)
			if !ok {
				return errors.New("cannot identify file inode")
			}
			key := [2]uint64{uint64(st.Dev), st.Ino}
			if first, ok := inodes[key]; ok {
				h.Typeflag, h.Linkname, h.Size = tar.TypeLink, first, 0
			} else {
				inodes[key] = h.Name
			}
		} else if !fi.IsDir() && fi.Mode()&os.ModeSymlink == 0 {
			return fmt.Errorf("unexpected special file %q in prepared tree", rel)
		}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if h.Typeflag == tar.TypeReg {
			f, err := guest.Open(rel)
			if err != nil {
				return err
			}
			_, err = io.CopyN(tw, f, h.Size)
			return errors.Join(err, f.Close())
		}
		return nil
	})
	return errors.Join(err, tw.Close())
}
