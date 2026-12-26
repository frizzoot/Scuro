// Package trust decides whether a program is safe for a root process to run.
package trust

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// CheckProgram refuses a program the root helper should not run: the path must
// be absolute and lead to an executable regular file, and nothing on the way
// may be owned by anyone but owner or writable by group or others: the file,
// each directory above it, each symbolic link and the directories that hold
// those links. Anyone who could change one of them could run code as root. The
// helper runs QEMU from a path fixed in its unit file, so this is what stops
// that path pointing somewhere a user controls. owner is 0 in production;
// tests use their own uid.
func CheckProgram(path string, owner uint32) error {
	return checkFile(path, owner, true)
}

// CheckFile applies the same ownership checks to an installed support file.
func CheckFile(path string, owner uint32) error {
	return checkFile(path, owner, false)
}

// CheckDir applies the same checks to a directory of a root process and to all
// that leads to it. What does not exist yet will be made by that process, below
// the last directory that does.
func CheckDir(path string, owner uint32) error {
	return walk(path, owner, true, func(at string, fi os.FileInfo) error {
		if !fi.IsDir() {
			return fmt.Errorf("%s is not a directory", at)
		}
		return nil
	})
}

// maxLinks is the number of symbolic links the kernel follows in one path.
const maxLinks = 40

func checkFile(path string, owner uint32, executable bool) error {
	return walk(path, owner, false, func(at string, fi os.FileInfo) error {
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", at)
		}
		if executable && fi.Mode().Perm()&0o111 == 0 {
			return fmt.Errorf("%s is not an executable file", at)
		}
		return nil
	})
}

// walk checks everything on the way to path, and hands what is there to target.
// With missing, the end of path may not exist yet: target then gets the last
// directory that does. That is not so for what a link leads to, because whoever
// makes it later decides what the link means, nor for a path that goes back up.
func walk(path string, owner uint32, missing bool, target func(at string, fi os.FileInfo) error) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%q is not an absolute path", path)
	}
	var errs []error
	checked := map[string]bool{}
	check := func(p string) (os.FileInfo, error) {
		fi, err := os.Lstat(p)
		if err != nil || checked[p] {
			return fi, err
		}
		checked[p] = true
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return nil, errors.New("cannot read file ownership on this platform")
		}
		if st.Uid != owner {
			errs = append(errs, fmt.Errorf("%s is owned by uid %d, not %d", p, st.Uid, owner))
		}
		// A link has no mode of its own: its directory decides who can replace it.
		if fi.Mode()&os.ModeSymlink == 0 && fi.Mode().Perm()&0o022 != 0 {
			errs = append(errs, fmt.Errorf("%s can be changed by group or others (mode %o)", p, fi.Mode().Perm()))
		}
		return fi, nil
	}
	// Walk the path as the kernel does. at never contains a link, so its
	// parent is also what ".." means.
	at := "/"
	fi, err := check(at)
	if err != nil {
		return err
	}
	links := 0
	// own is the length of the part of path that is left behind the links in
	// it. While rest is not shorter, name comes from a link.
	own := len(path) + 1
	for rest := path; rest != ""; {
		var name string
		name, rest, _ = strings.Cut(rest, "/")
		switch name {
		case "", ".":
			continue
		case "..":
			at = filepath.Dir(at)
			if fi, err = check(at); err != nil {
				return errors.Join(append(errs, err)...)
			}
			continue
		}
		next := filepath.Join(at, name)
		found, err := check(next)
		if missing && errors.Is(err, os.ErrNotExist) && len(rest) < own && !slices.Contains(strings.Split(rest, "/"), "..") {
			break
		}
		if err != nil {
			return errors.Join(append(errs, err)...)
		}
		if found.Mode()&os.ModeSymlink == 0 {
			if rest != "" && !found.IsDir() {
				return errors.Join(append(errs, fmt.Errorf("%s is not a directory", next))...)
			}
			at, fi = next, found
			continue
		}
		if links++; links > maxLinks {
			return fmt.Errorf("%s has too many symbolic links", path)
		}
		target, err := os.Readlink(next)
		if err != nil {
			return err
		}
		if filepath.IsAbs(target) {
			at = "/"
			if fi, err = check(at); err != nil {
				return err
			}
		}
		if len(rest) < own {
			own = len(rest)
		}
		rest = target + "/" + rest
	}
	if err := target(at, fi); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
