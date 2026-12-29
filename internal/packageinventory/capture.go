package packageinventory

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Capture writes the inventory into a private build root and only then removes
// package-manager metadata. os.Root confines access even with image symlinks.
func Capture(dir string) ([]byte, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if abs == "/" {
		return nil, errors.New("inventory: refusing the host root")
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	opened, err := root.Stat(".")
	if err != nil {
		return nil, err
	}
	host, err := os.Stat("/")
	if err != nil {
		return nil, err
	}
	if os.SameFile(opened, host) {
		return nil, errors.New("inventory: refusing an alias of the host root")
	}
	f, err := root.OpenFile("var/lib/dpkg/status", os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("inventory: package database unavailable: %w", err)
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("inventory: status must be a regular file")
	}
	inv, err := FromDPKG(f)
	f.Close()
	if err != nil {
		return nil, err
	}
	if err := distribution(root, inv); err != nil {
		return nil, err
	}
	data, err := Encode(inv)
	if err != nil {
		return nil, err
	}
	for _, path := range []string{"usr", "usr/lib", "usr/lib/scuro"} {
		if err := root.Mkdir(path, 0755); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		} else if err == nil {
			d, err := root.Open(path)
			if err != nil {
				return nil, err
			}
			err = d.Chmod(0755)
			d.Close()
			if err != nil {
				return nil, err
			}
		}
	}
	// Unlink first: neither a symlink nor an existing hardlink may be truncated.
	if err := root.Remove(Path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	out, err := root.OpenFile(Path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return nil, err
	}
	if err := out.Chmod(0644); err != nil {
		out.Close()
		return nil, err
	}
	_, writeErr := out.Write(data)
	closeErr := out.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return nil, err
	}
	for _, path := range []string{"var/lib/dpkg", "var/lib/apt", "var/cache/apt"} {
		if err := removeTree(root, path); err != nil {
			return nil, err
		}
	}
	return data, nil
}

func distribution(root *os.Root, inv *Inventory) error {
	file, err := root.OpenFile("usr/lib/os-release", os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		file, err = root.OpenFile("etc/os-release", os.O_RDONLY|syscall.O_NONBLOCK, 0)
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return errors.New("inventory: invalid os-release file")
	}
	return ParseOSRelease(file, inv)
}

// ParseOSRelease populates distribution, release, and codename on inv from a
// bounded os-release stream without opening host paths or executing code.
func ParseOSRelease(r io.Reader, inv *Inventory) error {
	data, err := io.ReadAll(io.LimitReader(r, 65537))
	if err != nil {
		return err
	}
	if len(data) > 65536 {
		return errors.New("inventory: os-release too large")
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		var dst *string
		switch key {
		case "ID":
			dst = &inv.Distribution
		case "VERSION_ID":
			dst = &inv.Release
		case "VERSION_CODENAME":
			dst = &inv.Codename
		default:
			continue
		}
		if seen[key] {
			return errors.New("inventory: duplicate distribution identity")
		}
		seen[key] = true
		if len(value) >= 2 && ((value[0] == '"' && value[len(value)-1] == '"') || (value[0] == '\'' && value[len(value)-1] == '\'')) {
			value = value[1 : len(value)-1]
		}
		if !distroRE.MatchString(value) {
			return errors.New("inventory: invalid distribution identity")
		}
		*dst = value
	}
	return nil
}

func removeTree(root *os.Root, path string) error {
	st, err := root.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if st.IsDir() {
		dir, err := root.Open(path)
		if err != nil {
			return err
		}
		names, err := dir.Readdirnames(-1)
		dir.Close()
		if err != nil && err != io.EOF {
			return err
		}
		for _, name := range names {
			if name == "." || name == ".." || strings.Contains(name, "/") {
				return errors.New("inventory: invalid directory entry")
			}
			if err := removeTree(root, path+"/"+name); err != nil {
				return err
			}
		}
	}
	return root.Remove(path)
}
