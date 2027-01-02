package recipe

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scuro/internal/imagebuild"
	"scuro/internal/imagesig"
	"scuro/internal/strictjson"
)

func newKey(t *testing.T) *imagesig.PrivateKey {
	t.Helper()
	_, priv, err := imagesig.Generate()
	if err != nil {
		t.Fatal(err)
	}
	key, err := imagesig.ParsePrivate(priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	return key
}

func build(n string) string { return "sha256:" + strings.Repeat(n, 64) }

func record(image, manifest string, release uint64) Record {
	return Record{Image: image, Release: release, Manifest: manifest, Origin: Origin{Recipe: image},
		Inputs: Inputs{Spec: imagebuild.Spec{Version: 1, Name: image, Kernel: "cpu", Release: "trixie", Snapshot: "20261227T000000Z", Packages: []string{"git"}}, SnapshotFrom: FromScuro}}
}

// save keeps the record of a build, after which the host has installed.
func save(t *testing.T, s Store, r Record, key *imagesig.PrivateKey, installed string) {
	t.Helper()
	staged, err := s.Stage(r, key)
	if err == nil {
		err = staged.Finish(installed)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestRecords(t *testing.T) {
	s, key := Store{filepath.Join(t.TempDir(), "state", "recipes")}, newKey(t)
	trusted := []imagesig.PublicKey{key.Public()}
	if f, err := s.Find("tools", build("a"), trusted); f != nil || err != nil {
		t.Fatal("found a record in no directory:", f, err)
	}
	if n, err := s.Forget("tools"); n != 0 || err != nil {
		t.Fatal(n, err)
	}
	if _, err := os.Lstat(s.Dir); err == nil {
		t.Fatal("a look made the directory")
	}
	for image, builds := range map[string][]string{"tools": {"a", "b"}, "tools-2": {"c"}, "tools-3": {"e"}} {
		for i, b := range builds {
			save(t, s, record(image, build(b), uint64(i+1)), key, "")
		}
	}
	find := func(manifest, want string, installed, verified bool) *Found {
		t.Helper()
		f, err := s.Find("tools", manifest, trusted)
		if err != nil || f == nil || f.Manifest != want || f.Installed != installed || f.Verified != verified {
			t.Fatalf("%s: %+v %v", manifest, f, err)
		}
		return f
	}
	if f := find(build("a"), build("a"), true, true); f.Publisher != key.Public().ID || f.Inputs.Spec.Snapshot != "20261227T000000Z" {
		t.Fatal(f.Record)
	}
	// Without a record of this build, it is the latest other one.
	find(build("d"), build("b"), false, true)
	find("", build("b"), false, true)
	trusted = nil
	find(build("a"), build("a"), true, false)
	trusted = []imagesig.PublicKey{key.Public()}

	next := newKey(t)
	unlock, err := s.lock("tools-3") // Forget removes it now
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		n, err := s.SignAgain(key.Public(), next)
		if err == nil && n != 3 {
			err = fmt.Errorf("signed %d records again", n)
		}
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatal("did not wait for another change:", err)
	case <-time.After(50 * time.Millisecond):
	}
	if err := os.Remove(s.path("tools-3", build("e"))); err != nil {
		t.Fatal(err)
	}
	unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if n, err := s.SignAgain(key.Public(), next); n != 0 || err != nil {
		t.Fatal("signed again twice:", n, err)
	}
	find(build("a"), build("a"), true, false)
	trusted = []imagesig.PublicKey{next.Public()}
	find(build("a"), build("a"), true, true)

	save(t, s, record("tools", build("d"), 4), next, build("b")) // another build won
	find(build("d"), build("b"), false, true)
	save(t, s, record("tools", build("d"), 4), next, build("d"))
	find(build("a"), build("d"), false, true)
	if n, err := s.Forget("tools"); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if f, err := s.Find("tools-2", build("c"), trusted); err != nil || f == nil {
		t.Fatal("forgot another image:", err)
	}
}

func TestRecordsThatCannotBeUsed(t *testing.T) {
	s, key := Store{filepath.Join(t.TempDir(), "recipes")}, newKey(t)
	trusted := []imagesig.PublicKey{key.Public()}
	for name, change := range map[string]func(*Record){
		"another spec": func(r *Record) { r.Inputs.Spec.Name = "other" },
		"no build":     func(r *Record) { r.Manifest = "sha256:abc" },
		"no packages":  func(r *Record) { r.Inputs.Spec.Packages = nil },
		"no snapshot":  func(r *Record) { r.Inputs.Spec.Snapshot = "" },
	} {
		r := record("tools", build("a"), 1)
		change(&r)
		if _, err := s.Stage(r, key); err == nil {
			t.Error("saved a record with", name)
		}
	}
	save(t, s, record("tools", build("a"), 1), key, build("a"))
	path := s.path("tools", build("a"))
	good, _ := os.ReadFile(path)
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Error("the record has mode", st.Mode())
	}
	write := func(data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A changed record is there, but nothing vouches for it.
	write(strings.Replace(string(good), `"git"`, `"vim"`, 1))
	if f, err := s.Find("tools", build("a"), trusted); err != nil || f == nil || f.Verified {
		t.Errorf("a changed record: %+v %v", f, err)
	}
	for name, test := range map[string]struct {
		data  string
		newer bool
	}{
		"damaged":       {data: string(good[:len(good)/2])},
		"a new field":   {data: strings.Replace(string(good), `"image"`, `"future": 1, "image"`, 1), newer: true},
		"a new format":  {data: strings.Replace(string(good), `"version": 1`, `"version": 2`, 1), newer: true},
		"new contents":  {data: `{"version": 2, "signature": ["a"]}`, newer: true},
		"another build": {data: strings.Replace(string(good), build("a"), build("b"), 1)},
	} {
		write(test.data)
		if _, err := s.Find("tools", build("a"), trusted); err == nil || strictjson.IsNewer(err) != test.newer {
			t.Errorf("%s: %v", name, err)
		}
		if f, err := s.Find("tools", build("c"), trusted); f != nil || err != nil {
			t.Errorf("%s, for another build: %v %v", name, f, err)
		}
	}
	os.Remove(path)
	os.Symlink("/dev/zero", path)
	if _, err := s.Find("tools", build("a"), trusted); err == nil {
		t.Error("followed a link")
	}
	os.Chmod(s.Dir, 0o755)
	if _, err := s.Find("tools", build("a"), trusted); err == nil {
		t.Error("used a directory that others can read")
	}
}
