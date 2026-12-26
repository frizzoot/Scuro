// Package alpha1test gives tests the data that v0.1.0-alpha.1 wrote
// (testdata/alpha1). Each later version must read it.
package alpha1test

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// Dir copies the folder name of testdata/alpha1/files and returns the copy. Only
// this user can open the files, as on a host. Git does not keep that.
func Dir(t testing.TB, name string) string {
	t.Helper()
	from, to := filepath.Join(files(t), name), filepath.Join(t.TempDir(), filepath.Base(name))
	err := filepath.WalkDir(from, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		if e.IsDir() {
			return os.MkdirAll(filepath.Join(to, rel), 0o700)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(to, rel), data, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	return to
}

// File reads one file.
func File(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(files(t), name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// files finds the data from the folder of the package under test.
func files(t testing.TB) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		found := filepath.Join(dir, "testdata", "alpha1", "files")
		if _, err := os.Stat(found); err == nil {
			return found
		}
		if dir == filepath.Dir(dir) {
			t.Fatal("testdata/alpha1/files was not found")
		}
		dir = filepath.Dir(dir)
	}
}
