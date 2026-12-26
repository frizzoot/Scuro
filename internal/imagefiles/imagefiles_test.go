package imagefiles

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func put(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if to, ok := strings.CutPrefix(body, "-> "); ok {
			if err := os.Symlink(to, p); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func image(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	put(t, dir, map[string]string{WorkloadPath: "{}", "usr/bin/sh": "sh", "bin": "-> usr/bin"})
	put(t, dir, files)
	if err := os.Chmod(filepath.Join(dir, "etc/scuro"), 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	info, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return info.Mode()
}

func TestAddCopiesTreesFilesAndTheWorkload(t *testing.T) {
	src := t.TempDir()
	put(t, src, map[string]string{
		"tree/etc/motd": "hello", "tree/opt/app/run": "run", "tree/opt/current": "-> app", "tree/etc/resolv.conf": "mine",
		"tree/etc/secret": "new", "prog": "prog", "workload.json": `{"argv":["/x"]}`,
	})
	os.Chmod(filepath.Join(src, "tree/opt/app/run"), 0o777|os.ModeSetuid)
	dir := image(t, map[string]string{"etc/resolv.conf": "-> ../run/resolv.conf", "etc/secret": "old"})
	os.Chmod(filepath.Join(dir, "etc/secret"), 0o600)
	sum := sha256.Sum256([]byte("prog"))
	err := Add(dir, Plan{
		Trees:    []string{filepath.Join(src, "tree")},
		Files:    []File{{Src: filepath.Join(src, "prog"), Dest: "/opt/new/dir/prog", SHA256: hex.EncodeToString(sum[:])}, {Src: filepath.Join(src, "prog"), Dest: "/bin/prog"}},
		Workload: filepath.Join(src, "workload.json"),
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"etc/motd": "hello", "opt/app/run": "run", "etc/resolv.conf": "mine", "etc/secret": "new",
		"opt/new/dir/prog": "prog", "usr/bin/prog": "prog", "usr/bin/sh": "sh", WorkloadPath: `{"argv":["/x"]}`,
	} {
		if got := read(t, filepath.Join(dir, name)); got != want {
			t.Errorf("%s holds %q, want %q", name, got, want)
		}
	}
	for name, want := range map[string]os.FileMode{
		"opt/app/run": 0o755, "etc/secret": 0o600, "etc/resolv.conf": 0o644, "opt/new/dir/prog": 0o755,
		"etc/scuro": os.ModeDir | 0o755, "opt/new/dir": os.ModeDir | 0o755, WorkloadPath: 0o644,
	} {
		if got := mode(t, filepath.Join(dir, name)); got != want {
			t.Errorf("%s has mode %v, want %v", name, got, want)
		}
	}
	if to, _ := os.Readlink(filepath.Join(dir, "opt/current")); to != "app" {
		t.Errorf("opt/current leads to %q", to)
	}
}

func TestAddNeverWritesOutsideTheImage(t *testing.T) {
	src := t.TempDir()
	put(t, src, map[string]string{"prog": "prog"})
	prog := filepath.Join(src, "prog")
	for name, tc := range map[string]struct {
		image, tree map[string]string
		plan        Plan
	}{
		"a file below a link":              {image: map[string]string{"var/run": "-> HOST"}, plan: Plan{Files: []File{{Src: prog, Dest: "/var/run/new"}}}},
		"a file below a link of a tree":    {tree: map[string]string{"opt": "-> HOST"}, plan: Plan{Files: []File{{Src: prog, Dest: "/opt/new"}}}},
		"a tree below a link":              {image: map[string]string{"var/run": "-> HOST"}, tree: map[string]string{"var/run/new": "x"}},
		"a file with dots":                 {plan: Plan{Files: []File{{Src: prog, Dest: "/../new"}}}},
		"the workload is a link":           {tree: map[string]string{WorkloadPath: "-> HOST/file"}},
		"the settings directory is a link": {tree: map[string]string{"etc": "-> HOST"}},
	} {
		host := t.TempDir()
		put(t, host, map[string]string{"file": "host", "scuro/workload.json": "host"})
		os.Chmod(filepath.Join(host, "scuro"), 0o700)
		fill := func(m map[string]string) map[string]string {
			out := map[string]string{}
			for k, v := range m {
				out[k] = strings.ReplaceAll(v, "HOST", host)
			}
			return out
		}
		dir := image(t, fill(tc.image))
		if tc.tree != nil {
			tree := t.TempDir()
			put(t, tree, fill(tc.tree))
			tc.plan.Trees = []string{tree}
		}
		if err := Add(dir, tc.plan); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := os.Stat(filepath.Join(host, "new")); err == nil {
			t.Errorf("%s: wrote to the host", name)
		}
		if read(t, filepath.Join(host, "file")) != "host" || mode(t, filepath.Join(host, "scuro")).Perm() != 0o700 {
			t.Errorf("%s: changed the host", name)
		}
	}
}

func TestAddReplacesALinkInsteadOfTheFileBehindIt(t *testing.T) {
	src, host := t.TempDir(), t.TempDir()
	put(t, src, map[string]string{"tree/etc/mtab": "tree", "prog": "prog"})
	put(t, host, map[string]string{"mounts": "host"})
	dir := image(t, map[string]string{"etc/mtab": "-> " + filepath.Join(host, "mounts"), "usr/bin/tool": "-> " + filepath.Join(host, "mounts")})
	if err := Add(dir, Plan{Trees: []string{filepath.Join(src, "tree")}, Files: []File{{Src: filepath.Join(src, "prog"), Dest: "/usr/bin/tool"}}}); err != nil {
		t.Fatal(err)
	}
	if got := read(t, filepath.Join(host, "mounts")); got != "host" {
		t.Errorf("the file on the host holds %q", got)
	}
	if read(t, filepath.Join(dir, "etc/mtab")) != "tree" || read(t, filepath.Join(dir, "usr/bin/tool")) != "prog" {
		t.Error("the files are not in the image")
	}
}

func TestAddRefuses(t *testing.T) {
	src := t.TempDir()
	put(t, src, map[string]string{"prog": "prog", "dir/usr/bin/sh/x": "x", "file/usr/bin": "x"})
	if err := syscall.Mkfifo(filepath.Join(src, "pipe"), 0o600); err != nil {
		t.Skip(err)
	}
	os.MkdirAll(filepath.Join(src, "special"), 0o755)
	syscall.Mkfifo(filepath.Join(src, "special/pipe"), 0o600)
	for name, p := range map[string]Plan{
		"another checksum":        {Files: []File{{Src: filepath.Join(src, "prog"), Dest: "/p", SHA256: strings.Repeat("0", 64)}}},
		"a pipe":                  {Files: []File{{Src: filepath.Join(src, "pipe"), Dest: "/p"}}},
		"a file for a directory":  {Files: []File{{Src: filepath.Join(src, "prog"), Dest: "/usr/bin"}}},
		"a missing file":          {Workload: filepath.Join(src, "none")},
		"a pipe in a tree":        {Trees: []string{filepath.Join(src, "special")}},
		"a directory over a file": {Trees: []string{filepath.Join(src, "dir")}},
		"a file over a directory": {Trees: []string{filepath.Join(src, "file")}},
	} {
		dir := image(t, nil)
		if err := Add(dir, p); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := os.Lstat(filepath.Join(dir, "p")); err == nil {
			t.Errorf("%s: left a file", name)
		}
	}
	dir := image(t, nil)
	if err := Add(dir, Plan{Trees: []string{filepath.Dir(dir)}}); err == nil {
		t.Error("copied an image into itself")
	}
	for _, dir := range []string{"/", "relative", "/proc/self/root"} {
		if err := Add(dir, Plan{}); err == nil {
			t.Errorf("%s: accepted as an image", dir)
		}
	}
}
