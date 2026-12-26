//go:build linux

package guestinstall

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"syscall"
)

// fsroot does every file operation for the installer inside one directory
// tree, through os.Root, so a symlink in a foreign image can never send a
// write outside it. Names are relative to the root ("etc/scuro/agent.conf").
type fsroot struct{ r *os.Root }

func openFS(dir string) (*fsroot, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &fsroot{r}, nil
}

func (f *fsroot) close() { f.r.Close() }

func clean(name string) (string, error) {
	n := path.Clean(strings.TrimPrefix(name, "/"))
	if n == "." || n == ".." || strings.HasPrefix(n, "../") {
		return "", fmt.Errorf("bad path %q", name)
	}
	return n, nil
}

// mkdirAll creates dir and any missing parents and returns the ones it made,
// outermost first.
func (f *fsroot) mkdirAll(dir string) ([]string, error) {
	dir, err := clean(dir)
	if err != nil {
		return nil, err
	}
	var made []string
	cur := ""
	for _, p := range strings.Split(dir, "/") {
		cur = path.Join(cur, p)
		err := f.r.Mkdir(cur, 0o755)
		switch {
		case err == nil:
			made = append(made, cur)
		case errors.Is(err, fs.ErrExist):
			st, serr := f.r.Stat(cur)
			if serr != nil || !st.IsDir() {
				return made, fmt.Errorf("/%s exists and is not a directory", cur)
			}
		default:
			return made, err
		}
	}
	return made, nil
}

// withParent opens the directory that holds name and calls fn with a path to
// it that stays valid (through /proc/self/fd) and the final component. The
// directory was opened through the root, so the path cannot leave it; the final
// component is never followed.
func (f *fsroot) withParent(name string, fn func(dirPath, base string) error) error {
	name, err := clean(name)
	if err != nil {
		return err
	}
	dir, base := path.Split(name)
	if dir == "" {
		dir = "."
	}
	d, err := f.r.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return fn(fmt.Sprintf("/proc/self/fd/%d", d.Fd()), base)
}

// lexists reports whether name exists, without following a final symlink.
func (f *fsroot) lexists(name string) bool {
	n, err := clean(name)
	if err != nil {
		return false
	}
	_, err = f.r.Lstat(n)
	return err == nil
}

func (f *fsroot) isDir(name string) bool {
	n, err := clean(name)
	if err != nil {
		return false
	}
	st, err := f.r.Stat(n)
	return err == nil && st.IsDir()
}

func (f *fsroot) readFile(name string, limit int64) ([]byte, error) {
	n, err := clean(name)
	if err != nil {
		return nil, err
	}
	h, err := f.r.Open(n)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	return io.ReadAll(io.LimitReader(h, limit))
}

// writeFile creates name with mode. It never overwrites a file it was not
// told it may (replace=false): the caller decides that from the manifest.
func (f *fsroot) writeFile(name string, data []byte, mode os.FileMode, replace bool) error {
	if err := f.stage(name, data, mode); err != nil {
		return err
	}
	err := f.place(name, replace)
	if err != nil {
		f.unstage(name)
	}
	return err
}

// stage writes a new file or link beside its final place, which place then
// gives it. unstage removes it again.
func (f *fsroot) stage(name string, data []byte, mode os.FileMode) error {
	tmp, err := stageName(name)
	if err != nil {
		return err
	}
	f.r.Remove(tmp)
	h, err := f.r.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, werr := h.Write(data)
	if err := errors.Join(werr, h.Close()); err != nil {
		f.r.Remove(tmp)
		return err
	}
	return nil
}

func (f *fsroot) stageLink(target, name string) error {
	tmp, err := stageName(name)
	if err != nil {
		return err
	}
	f.r.Remove(tmp)
	return f.withParent(tmp, func(dir, base string) error {
		return syscall.Symlink(target, dir+"/"+base)
	})
}

func (f *fsroot) place(name string, replace bool) error {
	if !replace && f.lexists(name) {
		return fmt.Errorf("/%s already exists and was not put there by Scuro", name)
	}
	tmp, err := stageName(name)
	if err != nil {
		return err
	}
	return f.withParent(name, func(dir, base string) error {
		return syscall.Rename(dir+"/"+path.Base(tmp), dir+"/"+base)
	})
}

func (f *fsroot) unstage(name string) {
	if tmp, err := stageName(name); err == nil {
		f.r.Remove(tmp)
	}
}

func stageName(name string) (string, error) {
	n, err := clean(name)
	return n + ".scuro-new", err
}

func (f *fsroot) remove(name string) error {
	n, err := clean(name)
	if err != nil {
		return err
	}
	err = f.r.Remove(n)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
