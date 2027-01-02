package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"scuro/internal/trust"
)

// toolRoot selects the tool tree that belongs to the running binary.
func toolRoot(exe string) (root string, installed bool) {
	switch filepath.Dir(exe) {
	case "/usr/bin":
		return "/usr/libexec/scuro", true
	case "/usr/local/bin":
		return "/usr/local/libexec/scuro", true
	default:
		if filepath.Base(filepath.Dir(exe)) == "bin" {
			return filepath.Dir(filepath.Dir(exe)), false
		}
		return "", false
	}
}

// ExecutableToolRoot is the tool tree of the running binary, and whether it is
// an installed one, not a checkout.
func ExecutableToolRoot() (root string, installed bool, err error) {
	exe, err := os.Executable()
	if err != nil {
		return "", false, err
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return "", false, err
	}
	root, installed = toolRoot(exe)
	if root == "" {
		return "", false, errors.New("cannot find the tool directory for this Scuro binary")
	}
	return root, installed, nil
}

// ShareDir is where the installation of the running binary keeps its files for
// all users, such as the recipes: PackageDir, or its counterpart in /usr/local
// after an install from a source directory or a release archive.
func ShareDir() string {
	if root, installed, err := ExecutableToolRoot(); err == nil && installed {
		return shareDir(root)
	}
	return PackageDir
}

// shareDir is the directory that goes with the installed tool tree root.
func shareDir(root string) string {
	return filepath.Join(filepath.Dir(filepath.Dir(root)), "share", "scuro")
}

// CheckToolFiles validates the fixed inputs a command will read from its
// installation. The privileged copies have no checkout fallback.
func CheckToolFiles(root string, installed bool, names ...string) error {
	for _, name := range names {
		path := filepath.Join(root, name)
		st, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if !st.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", path)
		}
		if installed {
			real, err := filepath.EvalSymlinks(path)
			if err != nil {
				return err
			}
			if real != path {
				return fmt.Errorf("%s has a symbolic link in its path", path)
			}
			if err := trust.CheckFile(path, 0); err != nil {
				return err
			}
		}
	}
	return nil
}
