package trust

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckProgram(t *testing.T) {
	uid := uint32(os.Getuid())
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	prog := filepath.Join(dir, "prog")
	if err := os.WriteFile(prog, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The temp dir's own parents (e.g. a sticky, world-writable /tmp) are not ours to
	// change, so only assert on the verdict for the pieces this test controls.
	err := CheckProgram(prog, uid)
	if err != nil {
		t.Logf("parents of the temp dir are not private here (fine): %v", err)
	}

	cases := map[string]func() string{
		"relative path": func() string { return "prog" },
		"directory":     func() string { return dir },
		"not executable": func() string {
			p := filepath.Join(dir, "data")
			os.WriteFile(p, nil, 0o644)
			return p
		},
		"group writable": func() string {
			p := filepath.Join(dir, "gw")
			os.WriteFile(p, []byte("x"), 0o755)
			os.Chmod(p, 0o775)
			return p
		},
		"wrong owner": func() string { return prog },
	}
	for name, mk := range cases {
		owner := uid
		if name == "wrong owner" {
			owner = uid + 1
		}
		if err := CheckProgram(mk(), owner); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// A symlink to a file in a world-writable directory is judged by where it points.
	link := filepath.Join(dir, "link")
	os.Symlink(prog, link)
	wd := filepath.Join(dir, "wd")
	os.Mkdir(wd, 0o777)
	os.Chmod(wd, 0o777)
	target := filepath.Join(wd, "evil")
	os.WriteFile(target, []byte("x"), 0o755)
	os.Remove(link)
	os.Symlink(target, link)
	if err := CheckProgram(link, uid); err == nil {
		t.Error("symlink into a world-writable directory accepted")
	}
}

// Whoever can replace a link on the way decides what runs, so its owner and
// its directory count as much as the program it leads to.
func TestCheckProgramWalksLinks(t *testing.T) {
	uid := uint32(os.Getuid())
	dir := t.TempDir()
	open, private := filepath.Join(dir, "open"), filepath.Join(dir, "private")
	for p, mode := range map[string]os.FileMode{open: 0o777, private: 0o755} {
		if err := os.Mkdir(p, 0o755); err != nil {
			t.Fatal(err)
		}
		os.Chmod(p, mode)
	}
	prog := filepath.Join(private, "prog")
	if err := os.WriteFile(prog, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := func(target, p string) string {
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	complaint := open + " can be changed"
	for name, c := range map[string]struct {
		path string
		bad  bool
	}{
		"direct":                         {prog, false},
		"link in a private directory":    {link(prog, filepath.Join(private, "l1")), false},
		"relative link":                  {link("../private/prog", filepath.Join(private, "l2")), false},
		"linked directory":               {filepath.Join(link(private, filepath.Join(dir, "d1")), "prog"), false},
		"link in an open directory":      {link(prog, filepath.Join(open, "l3")), true},
		"directory link in an open one":  {filepath.Join(link(private, filepath.Join(open, "d2")), "prog"), true},
		"chain through an open one":      {link(filepath.Join(open, "l3"), filepath.Join(private, "l4")), true},
		"dots through an open directory": {open + "/../private/prog", true},
	} {
		// Directories above the test's own can add complaints of their own.
		if err := CheckProgram(c.path, uid); (err != nil && strings.Contains(err.Error(), complaint)) != c.bad {
			t.Errorf("%s: %v", name, err)
		}
	}
	loop := filepath.Join(private, "loop")
	link(loop, loop)
	if err := CheckProgram(loop, uid); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Errorf("loop: %v", err)
	}
	if err := CheckProgram(filepath.Join(private, "none"), uid); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing: %v", err)
	}
}

func TestCheckDir(t *testing.T) {
	uid := uint32(os.Getuid())
	dir := t.TempDir()
	refused := func(path, part string) {
		t.Helper()
		if err := CheckDir(path, uid); err == nil || !strings.Contains(err.Error(), part) {
			t.Errorf("%s: %v", path, err)
		}
	}
	about := func(path, part string) {
		t.Helper()
		// The parents of the test's directory may be open to others. That is
		// reported, but not what this asks.
		if err := CheckDir(path, uid); err != nil && strings.Contains(err.Error(), part) {
			t.Errorf("%s: %v", path, err)
		}
	}
	os.Mkdir(filepath.Join(dir, "store"), 0o755)
	os.Mkdir(filepath.Join(dir, "open"), 0o755)
	os.Chmod(filepath.Join(dir, "open"), 0o777)
	os.Mkdir(filepath.Join(dir, "open", "store"), 0o755)
	os.WriteFile(filepath.Join(dir, "file"), nil, 0o644)
	os.Symlink("open/store", filepath.Join(dir, "link"))
	about(filepath.Join(dir, "store"), "store")
	about(filepath.Join(dir, "store", "not", "yet"), "store")
	refused(filepath.Join(dir, "open", "store"), "can be changed")
	refused(filepath.Join(dir, "open", "not", "yet"), "can be changed")
	refused(filepath.Join(dir, "link"), "can be changed")
	refused(filepath.Join(dir, "file"), "not a directory")
	refused(filepath.Join(dir, "file", "below"), "not a directory")
	// What a link leads to must exist: whoever makes it decides what is in it.
	os.Symlink("open/none", filepath.Join(dir, "dangling"))
	refused(filepath.Join(dir, "dangling"), "can be changed")
	refused(filepath.Join(dir, "dangling"), "no such file")
	refused(filepath.Join(dir, "dangling", "store"), "no such file")
	os.Symlink("store", filepath.Join(dir, "good"))
	about(filepath.Join(dir, "good", "not", "yet"), "no such file")
	os.Symlink("/", filepath.Join(dir, "root"))
	about(filepath.Join(dir, "root"), "not a directory")
	// The way through a directory counts, also when the end does not exist.
	refused(dir+"/open/../store/new", "can be changed")
	refused(dir+"/store/new/../../open/new", "no such file")
	refused("store", "absolute")
}
