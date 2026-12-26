package ociimport

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWhiteoutsOnlyAffectLowerLayers(t *testing.T) {
	for _, opaque := range []bool{false, true} {
		for _, explicitDir := range []bool{false, true} {
			for _, markerFirst := range []bool{false, true} {
				t.Run(strings.Join([]string{map[bool]string{false: "delete", true: "opaque"}[opaque], map[bool]string{false: "implicit", true: "explicit"}[explicitDir], map[bool]string{false: "last", true: "first"}[markerFirst]}, "/"), func(t *testing.T) {
					lower := []ent{d("a"), d("a/b"), f("a/b/old", "old"), f("a/gone", "lower"), f("keep", "keep")}
					upper := []ent{f("a/b/new", "new"), f("a/gone", "upper")}
					if explicitDir {
						upper = append([]ent{d("a/b")}, upper...)
					}
					marker := f("a/.wh.gone", "")
					if opaque {
						marker = f("a/.wh..wh..opq", "")
					}
					if markerFirst {
						upper = append([]ent{marker}, upper...)
					} else {
						upper = append(upper, marker)
					}
					lim := DefaultLimits
					lim.MaxBytes = 20
					lim.MaxEntries = len(lower) + len(upper) // two passes must count once
					dir, st, err := unpack(t, dockerSave(t, map[string]any{}, false, lower, upper), lim)
					if err != nil {
						t.Fatal(err)
					}
					for rel, want := range map[string]string{"a/b/new": "new", "a/gone": "upper", "keep": "keep"} {
						got, err := os.ReadFile(filepath.Join(dir, rel))
						if err != nil || string(got) != want {
							t.Errorf("%s: %q, %v", rel, got, err)
						}
					}
					if exists(dir, "a/b/old") == opaque {
						t.Errorf("lower child presence incorrect (opaque=%v)", opaque)
					}
					if st.Files != 5 {
						t.Errorf("files counted twice: %+v", st)
					}
				})
			}
		}
	}
}

func TestStartupPathsUseGuestSemantics(t *testing.T) {
	root := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Chmod(root, 0o755))
	for _, dir := range []string{"usr/bin", "app", "private", "etc-real"} {
		must(os.MkdirAll(filepath.Join(root, dir), 0o755))
	}
	must(os.WriteFile(filepath.Join(root, "usr/bin/prog"), []byte("executable"), 0o755))
	must(os.WriteFile(filepath.Join(root, "app/plain"), nil, 0o644))
	must(os.WriteFile(filepath.Join(root, "app/owner-only"), nil, 0o700))
	must(os.WriteFile(filepath.Join(root, "private/prog"), nil, 0o755))
	must(os.Chmod(filepath.Join(root, "private"), 0o700))
	for _, rel := range []string{"usr", "usr/bin", "usr/bin/prog", "app", "etc-real"} {
		must(os.Chmod(filepath.Join(root, rel), 0755))
	}
	for rel, target := range map[string]string{"bin": "/usr/bin", "app/good": "../bin/prog", "app/broken": "/missing", "app/cycle": "cycle", "app/back": "/usr/bin", "etc": "/etc-real"} {
		must(os.Symlink(target, filepath.Join(root, rel)))
	}
	must(os.WriteFile(filepath.Join(root, "etc-real/passwd"), []byte("bob:x:1234:2345::/:/bin/prog\n"), 0o644))
	for name, tc := range map[string]struct {
		cmd, wd string
		ok      bool
	}{
		"absolute parent link": {"/bin/prog", "/app", true},
		"relative final link":  {"/app/good", "/", true},
		"symlink working dir":  {"prog", "/bin", true},
		"link before dotdot":   {"/app/back/../bin/prog", "/", true},
		"non executable":       {"/app/plain", "/", false},
		"owner executable":     {"/app/owner-only", "/", false},
		"inaccessible parent":  {"/private/prog", "/", false},
		"broken link":          {"/app/broken", "/", false},
		"cycle":                {"/app/cycle", "/", false},
		"missing workdir":      {"/bin/prog", "/missing", false},
		"file workdir":         {"/bin/prog", "/usr/bin/prog", false},
		"inaccessible workdir": {"/bin/prog", "/private", false},
	} {
		t.Run(name, func(t *testing.T) {
			img := &Image{}
			img.Config.Config.Cmd = []string{tc.cmd}
			img.Config.Config.WorkingDir = tc.wd
			img.Config.Config.User = "bob"
			w, _, err := img.Workload(root)
			if (err == nil) != tc.ok {
				t.Fatalf("workload=%+v err=%v, success wanted %v", w, err, tc.ok)
			}
			if err == nil && (w.UID != 1234 || w.GID != 2345) {
				t.Fatalf("guest passwd symlink not resolved: %+v", w)
			}
		})
	}
}

func TestStartupPathsCannotConsultHostFiles(t *testing.T) {
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "prog"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "passwd"), []byte("hostonly:x:1234:2345::/:/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	os.Chmod(root, 0o755)
	if err := os.Symlink(outside, filepath.Join(root, "host")); err != nil {
		t.Fatal(err)
	}
	if _, err := findProgram(root, "/host/prog", nil, "/"); err == nil {
		t.Fatal("accepted program from host")
	}
	if err := os.Symlink(outside, filepath.Join(root, "etc")); err != nil {
		t.Fatal(err)
	}
	if pw := lookupPasswd(root, "hostonly", -1); pw != nil {
		t.Fatalf("read host passwd: %+v", pw)
	}
}

func TestWhiteoutMustBeEmptyRegularFile(t *testing.T) {
	for name, entry := range map[string]ent{"payload": f(".wh.file", "payload"), "symlink": sym(".wh.file", "file"), "directory": d(".wh.file")} {
		t.Run(name, func(t *testing.T) {
			_, _, err := unpack(t, dockerSave(t, map[string]any{}, false, []ent{entry}), DefaultLimits)
			if err == nil || !strings.Contains(err.Error(), "empty regular file") {
				t.Fatalf("invalid whiteout: %v", err)
			}
		})
	}
}
