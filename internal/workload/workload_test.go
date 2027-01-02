package workload

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) string {
		p := filepath.Join(dir, "w.json")
		os.WriteFile(p, []byte(s), 0o644)
		return p
	}
	if _, err := Load(write(`{"argv":["/usr/bin/python3","-m","app"],"uid":1000,"gid":1000,
		"modules":["/usr/lib/modules/nvidia.ko"],"nvidia_nodes":true}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(write(`{"argv":["/bin/sh"],"uid":1000,"gid":1000,
		"modules":["/m/nvidia.ko","/m/nvidia-drm.ko"],"module_params":{"nvidia-drm":"modeset=1 fbdev=1"}}`)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{"argv":["/bin/sh"],"uid":1000,"gid":1000,"modules":["/m/a.ko"],"module_params":{"a":"x;rm -rf /"}}`,
		`{"argv":["/bin/sh"],"uid":1000,"gid":1000,"modules":["/m/a.ko"],"module_params":{"b":"x=1"}}`,
		`{"argv":["/bin/sh"],"uid":0,"gid":0}`,
		`{"argv":["sh"],"uid":1000,"gid":1000}`,
		`{"argv":[],"uid":1000,"gid":1000}`,
		`{"argv":["/bin/sh"],"uid":1000,"gid":1000,"extra":1}`,
		`{"argv":["/bin/sh"],"uid":1000,"gid":1000,"env":["NOEQUALS"]}`,
		`{"argv":["/bin/sh"],"uid":1000,"gid":1000,"modules":["nvidia"]}`,
	} {
		if _, err := Load(write(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestRootVault(t *testing.T) {
	ok := &File{Root: RootVault, Argv: []string{"/usr/sbin/sshd", "-D"}}
	if err := ok.Validate(); err != nil {
		t.Fatalf("root in the vault refused: %v", err)
	}
	if !ok.MachineRoot() {
		t.Fatal("MachineRoot false")
	}
	for name, w := range map[string]*File{
		"vault with a user":     {Root: RootVault, Argv: []string{"/bin/sh"}, UID: 1000, GID: 1000},
		"vault writable paths":  {Root: RootVault, Argv: []string{"/bin/sh"}, WritablePaths: []string{"/var/lib/x"}},
		"unknown root":          {Root: "scratch", Argv: []string{"/bin/sh"}, UID: 1000, GID: 1000},
		"root without the mode": {Argv: []string{"/bin/sh"}},
	} {
		if err := w.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestValidIDs(t *testing.T) {
	for id, want := range map[int64]bool{-1: false, 0: false, 1: true, 1000: true, 4294967294: true, 4294967295: false, 4294967296: false} {
		if ValidID(int(id)) != want && int64(int(id)) == id {
			t.Errorf("%d: want %v", id, want)
		}
	}
	if err := (&File{Argv: []string{"/bin/true"}, UID: 1000, GID: 1000}).Validate(); err != nil {
		t.Fatal(err)
	}
}
