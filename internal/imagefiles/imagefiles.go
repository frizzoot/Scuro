// Package imagefiles adds the files of an image spec to the root tree of an
// image that is being built. The tree belongs to root, so this runs as root on
// the build host, and the tree is full of links that mean something only inside
// the finished image: /var/run leads to /run. A copy that followed one would
// write to the host. Everything here goes through os.Root, which refuses that.
package imagefiles

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"

	"scuro/internal/strictjson"
)

// WorkloadPath is the workload file in the image, relative to its root.
const WorkloadPath = "etc/scuro/workload.json"

// Plan says what to add, in this order. Source paths are on the build host.
type Plan struct {
	Trees    []string `json:"trees,omitempty"`    // directories copied over the root of the image
	Files    []File   `json:"files,omitempty"`    // programs, executable for everyone
	Workload string   `json:"workload,omitempty"` // the file that becomes WorkloadPath
}

// File is one program. With SHA256, the bytes that are copied must have it.
type File struct {
	Src    string `json:"src"`
	Dest   string `json:"dest"`
	SHA256 string `json:"sha256,omitempty"`
}

// Read reads a plan.
func Read(r io.Reader) (Plan, error) {
	var p Plan
	data, err := io.ReadAll(io.LimitReader(r, 1<<20+1))
	if err != nil {
		return p, err
	}
	if len(data) > 1<<20 {
		return p, errors.New("the list of files is too long")
	}
	return p, strictjson.Unmarshal(data, &p)
}

// Add adds what p names to the root tree in dir.
func Add(dir string, p Plan) error {
	root, err := openTree(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, t := range p.Trees {
		if err := addTree(root, t); err != nil {
			return fmt.Errorf("tree %s: %w", t, err)
		}
	}
	etc := path.Dir(WorkloadPath)
	if len(p.Trees) > 0 {
		// This directory is for root alone in the base tree. A tree puts files
		// there for the workload's user to read, so open the directory. The
		// files keep their modes.
		if err := realDir(root, etc); err != nil {
			return err
		}
		if err := root.Chmod(etc, 0o755); err != nil {
			return err
		}
	}
	for _, f := range p.Files {
		if err := addFile(root, f.Src, strings.TrimPrefix(f.Dest, "/"), 0o755, f.SHA256); err != nil {
			return fmt.Errorf("file %s: %w", f.Src, err)
		}
	}
	if p.Workload != "" {
		if err := realDir(root, etc); err != nil {
			return err
		}
		if err := addFile(root, p.Workload, WorkloadPath, 0o644, ""); err != nil {
			return fmt.Errorf("workload %s: %w", p.Workload, err)
		}
	}
	// The build reads this file next, as root.
	if err := realDir(root, etc); err != nil {
		return err
	}
	if info, err := root.Lstat(WorkloadPath); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("/%s in the image is not a file", WorkloadPath)
	}
	return nil
}

// openTree opens the build tree, which is never the host's own root.
func openTree(dir string) (*os.Root, error) {
	if !filepath.IsAbs(dir) {
		return nil, errors.New("the path of the image tree must be absolute")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	tree, err := root.Stat(".")
	host, herr := os.Stat("/")
	if err = errors.Join(err, herr); err == nil && os.SameFile(tree, host) {
		err = errors.New("the image tree is the root of this host")
	}
	if err != nil {
		root.Close()
		return nil, err
	}
	return root, nil
}

func realDir(root *os.Root, name string) error {
	for _, p := range parents(name) {
		if info, err := root.Lstat(p); err != nil {
			return err
		} else if !info.IsDir() {
			return fmt.Errorf("/%s in the image is not a directory", p)
		}
	}
	return nil
}

// parents lists a/b/c as a, a/b and a/b/c.
func parents(name string) []string {
	var out []string
	cur := ""
	for part := range strings.SplitSeq(name, "/") {
		cur = path.Join(cur, part)
		out = append(out, cur)
	}
	return out
}

// addTree copies what is in src over the image, as cp -r does: directories are
// merged, files take the place of files, links are copied as links. New files
// have no set-id bits.
func addTree(root *os.Root, src string) error {
	from, err := os.OpenRoot(src)
	if err != nil {
		return err
	}
	defer from.Close()
	image, err := root.Stat(".")
	if err != nil {
		return err
	}
	return addDir(root, from, ".", image)
}

// addDir copies one directory of a tree. image is the root of the image itself,
// which must not be somewhere in the tree.
func addDir(root, from *os.Root, dir string, image fs.FileInfo) error {
	d, err := from.Open(dir)
	if err != nil {
		return err
	}
	entries, err := d.ReadDir(-1)
	d.Close()
	if err != nil {
		return err
	}
	for _, e := range entries {
		name := path.Join(dir, e.Name())
		info, err := from.Lstat(name)
		if err != nil {
			return err
		}
		switch old, oldErr := root.Lstat(name); {
		case oldErr != nil && !errors.Is(oldErr, fs.ErrNotExist):
			return oldErr
		case os.SameFile(info, image):
			return errors.New("it holds the image that is being built")
		case info.IsDir():
			if oldErr != nil {
				err = makeDir(root, name, info.Mode().Perm())
			} else if !old.IsDir() {
				err = fmt.Errorf("/%s is a directory here and not in the image. If it is a link there, use the path that it leads to", name)
			}
			if err == nil {
				err = addDir(root, from, name, image)
			}
		case oldErr == nil && old.IsDir():
			err = fmt.Errorf("/%s is a directory in the image and not here", name)
		case info.Mode().IsRegular():
			perm := info.Mode().Perm() &^ 0o022
			if oldErr == nil && old.Mode().IsRegular() {
				perm = old.Mode().Perm()
			}
			err = copyRegular(root, name, perm, "", func() (*os.File, error) {
				return from.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
			})
		case info.Mode().Type() == fs.ModeSymlink:
			var target string
			if target, err = from.Readlink(name); err == nil {
				if err = remove(root, name); err == nil {
					err = root.Symlink(target, name)
				}
			}
		default:
			err = fmt.Errorf("/%s is not a file, a directory or a link", name)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func addFile(root *os.Root, src, dest string, perm fs.FileMode, sum string) error {
	dest = path.Clean(dest)
	if !fs.ValidPath(dest) || dest == "." {
		return fmt.Errorf("%q is not a path inside the image", dest)
	}
	if dir := path.Dir(dest); dir != "." {
		// A link that stays inside the image is followed: /bin leads to usr/bin.
		for _, p := range parents(dir) {
			info, err := root.Stat(p)
			if errors.Is(err, fs.ErrNotExist) {
				err = makeDir(root, p, 0o755)
			} else if err == nil && !info.IsDir() {
				err = fmt.Errorf("/%s in the image is not a directory", p)
			}
			if err != nil {
				return err
			}
		}
	}
	if info, err := root.Lstat(dest); err == nil && info.IsDir() {
		return fmt.Errorf("/%s in the image is a directory", dest)
	}
	return copyRegular(root, dest, perm, sum, func() (*os.File, error) {
		return os.OpenFile(src, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	})
}

// copyRegular writes a new file, never through one that is there already.
func copyRegular(root *os.Root, name string, perm fs.FileMode, sum string, open func() (*os.File, error)) error {
	in, err := open()
	if err != nil {
		return err
	}
	defer in.Close()
	if info, err := in.Stat(); err != nil {
		return err
	} else if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a file", in.Name())
	}
	if err := remove(root, name); err != nil {
		return err
	}
	out, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, h), in)
	if err == nil {
		err = out.Chmod(perm)
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && sum != "" {
		if got := hex.EncodeToString(h.Sum(nil)); got != sum {
			err = fmt.Errorf("it does not have the expected checksum (want %s, have %s)", sum, got)
		}
	}
	if err != nil {
		root.Remove(name)
	}
	return err
}

func makeDir(root *os.Root, name string, perm fs.FileMode) error {
	if err := root.Mkdir(name, 0o700); err != nil {
		return err
	}
	return root.Chmod(name, perm&^0o022)
}

func remove(root *os.Root, name string) error {
	if err := root.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
