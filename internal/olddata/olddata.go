// Package olddata gives tests the data that earlier releases wrote
// (testdata/alpha1 and testdata/alpha4). Each later version must read it.
package olddata

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// Release is an earlier release, as the name of its directory in testdata.
type Release string

// The releases whose data is kept.
const (
	Alpha1 Release = "alpha1"
	Alpha4 Release = "alpha4"
)

// Each runs test with the data of each release. The same programs made it, so
// it has the same names and values.
func Each(t *testing.T, test func(*testing.T, Release)) {
	for _, r := range []Release{Alpha1, Alpha4} {
		t.Run(string(r), func(t *testing.T) { test(t, r) })
	}
}

// Dir copies the directory name of the data and returns the copy. Only this user
// can open the files, as on a host. Git does not keep that.
func (r Release) Dir(t testing.TB, name string) string {
	t.Helper()
	from, to := filepath.Join(r.files(t), name), filepath.Join(t.TempDir(), filepath.Base(name))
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

// File reads one file of the data.
func (r Release) File(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(r.files(t), name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Later changes the JSON file at path into one of a later version of Scuro. It
// puts change, such as `"field":true`, before the first field. A field that
// the file has keeps its value only when it comes later, so to change a field
// name it in drop. The result fails the test when something changed the file.
func Later(t testing.TB, path, change string, drop ...string) (unchanged func()) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	for _, name := range drop {
		if _, ok := fields[name]; !ok {
			t.Fatalf("%s has no field %s", path, name)
		}
		delete(fields, name)
	}
	rest, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	if len(fields) > 0 {
		change += ","
	}
	later := []byte("{" + change + string(rest[1:]))
	if err := os.WriteFile(path, later, 0o600); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if now, err := os.ReadFile(path); err != nil || !bytes.Equal(now, later) {
			t.Errorf("%s was changed (%v)", path, err)
		}
	}
}

// files finds the data from the directory of the package under test.
func (r Release) files(t testing.TB) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		found := filepath.Join(dir, "testdata", string(r), "files")
		if _, err := os.Stat(found); err == nil {
			return found
		}
		if dir == filepath.Dir(dir) {
			t.Fatalf("testdata/%s/files was not found", r)
		}
		dir = filepath.Dir(dir)
	}
}
