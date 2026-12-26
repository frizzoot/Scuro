//go:build linux

package guestinstall

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeAgent(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "agent")
	if err := os.WriteFile(p, staticELF(), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// staticELF is a 64-byte ELF64 header for x86-64 with no program headers.
func staticELF() []byte {
	h := make([]byte, 64)
	copy(h, "\x7fELF")
	h[4], h[5], h[6] = 2, 1, 1 // 64-bit, little endian, version 1
	h[16] = 2                  // ET_EXEC
	h[18] = 62                 // EM_X86_64
	h[20] = 1
	h[52], h[54] = 64, 56 // ehsize, phentsize
	return h
}

var testUI = UI{
	OK:   func(w io.Writer, format string, a ...any) { fmt.Fprintf(w, format, a...) },
	Note: func(w io.Writer, format string, a ...any) { fmt.Fprintf(w, format, a...) },
	Warn: func(w io.Writer, format string, a ...any) { fmt.Fprintf(w, format, a...) },
	Err:  func(w io.Writer, msg string, hints ...string) { fmt.Fprint(w, msg) },
}

func guest(t *testing.T, files map[string]string, dirs ...string) string {
	t.Helper()
	root := t.TempDir()
	for n, c := range files {
		p := filepath.Join(root, n)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range dirs {
		os.MkdirAll(filepath.Join(root, d), 0o755)
	}
	return root
}

func tree(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		out = append(out, strings.TrimPrefix(p, root))
		return nil
	})
	return out
}

var debianish = map[string]string{"etc/os-release": "ID=debian\nPRETTY_NAME=\"Debian GNU/Linux 13\"\n"}

func TestInstallRemoveSystemd(t *testing.T) {
	root := guest(t, debianish, "usr/lib/systemd/system", "etc/systemd/system")
	before := tree(t, root)
	rep, err := Install(Options{Root: root, Agent: fakeAgent(t)})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Target.Init != Systemd {
		t.Fatalf("init = %s", rep.Target.Init)
	}
	for _, p := range []string{"opt/scuro/scuro-agent", "opt/scuro/install.json", "etc/systemd/system/scuro-agent.service"} {
		if _, err := os.Stat(filepath.Join(root, p)); err != nil {
			t.Errorf("missing %s", p)
		}
	}
	l, err := os.Readlink(filepath.Join(root, "etc/systemd/system/multi-user.target.wants/scuro-agent.service"))
	if err != nil || l != "../scuro-agent.service" {
		t.Errorf("enable link = %q, %v", l, err)
	}
	// Running again upgrades without complaint.
	if _, err := Install(Options{Root: root, Agent: fakeAgent(t)}); err != nil {
		t.Fatalf("second install: %v", err)
	}
	if _, err := Remove(root, false); err != nil {
		t.Fatal(err)
	}
	after := tree(t, root)
	if strings.Join(before, "\n") != strings.Join(after, "\n") {
		t.Errorf("remove left changes:\nbefore %v\nafter  %v", before, after)
	}
	if _, err := Remove(root, false); err == nil {
		t.Error("second remove should say nothing is installed")
	}
}

func TestInitDetection(t *testing.T) {
	for _, c := range []struct {
		dirs []string
		want Init
	}{
		{[]string{"usr/lib/systemd/system"}, Systemd},
		{[]string{"etc/init.d"}, SysV},
		{[]string{"etc/sv", "etc/runit"}, Runit},
		{nil, NoInit},
	} {
		root := guest(t, debianish, c.dirs...)
		rep, err := Install(Options{Root: root, Agent: fakeAgent(t), DryRun: true})
		if err != nil {
			t.Fatal(err)
		}
		if rep.Target.Init != c.want {
			t.Errorf("%v: init = %s, want %s", c.dirs, rep.Target.Init, c.want)
		}
	}
	root := guest(t, map[string]string{"etc/os-release": "ID=alpine\n", "sbin/openrc-run": ""}, "etc/init.d")
	rep, _ := Install(Options{Root: root, Agent: fakeAgent(t), DryRun: true})
	if rep.Target.Init != OpenRC {
		t.Errorf("openrc not detected: %s", rep.Target.Init)
	}
}

func TestDryRunChangesNothing(t *testing.T) {
	root := guest(t, debianish, "usr/lib/systemd/system")
	before := tree(t, root)
	rep, err := Install(Options{Root: root, Agent: fakeAgent(t), DryRun: true})
	if err != nil || len(rep.Files) == 0 {
		t.Fatalf("%v %v", rep, err)
	}
	if strings.Join(before, "\n") != strings.Join(tree(t, root), "\n") {
		t.Error("dry run wrote files")
	}
}

func TestRefusals(t *testing.T) {
	agent := fakeAgent(t)
	cases := map[string]struct {
		root string
		opt  Options
		want string
	}{
		"not a linux root": {guest(t, nil), Options{}, "os-release"},
		"nixos":            {guest(t, map[string]string{"etc/os-release": "ID=nixos\n"}), Options{}, "NixOS"},
		"bad config":       {guest(t, debianish), Options{Config: "rm -rf /"}, "not a scuro.*"},
	}
	for name, c := range cases {
		c.opt.Root, c.opt.Agent = c.root, agent
		if _, err := Install(c.opt); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
	// A file the OS or the user already has at our path is never replaced.
	root := guest(t, map[string]string{"etc/os-release": "ID=x\n", "opt/scuro/scuro-agent": "theirs"})
	if _, err := Install(Options{Root: root, Agent: agent}); err == nil {
		t.Error("overwrote a file that was not ours")
	}
	if b, _ := os.ReadFile(filepath.Join(root, "opt/scuro/scuro-agent")); string(b) != "theirs" {
		t.Error("their file changed")
	}
	// A dynamic or non-ELF agent is refused.
	bad := filepath.Join(t.TempDir(), "agent")
	os.WriteFile(bad, []byte("#!/bin/sh\n"), 0o755)
	if _, err := Install(Options{Root: guest(t, debianish), Agent: bad}); err == nil {
		t.Error("accepted a script as the agent")
	}
}

func TestArchMismatch(t *testing.T) {
	root := guest(t, debianish, "usr/lib/systemd/system")
	arm := staticELF()
	arm[18], arm[19] = 183, 0 // EM_AARCH64
	os.MkdirAll(filepath.Join(root, "usr/bin"), 0o755)
	os.WriteFile(filepath.Join(root, "usr/bin/env"), arm, 0o755)
	if _, err := Install(Options{Root: root, Agent: fakeAgent(t)}); err == nil || !strings.Contains(err.Error(), "arm64") {
		t.Errorf("err = %v", err)
	}
}

// A symlink inside the image must not redirect a write to the host.
func TestSymlinkEscape(t *testing.T) {
	outside := t.TempDir()
	root := guest(t, debianish, "usr/lib/systemd/system")
	if err := os.Symlink(outside, filepath.Join(root, "opt")); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(Options{Root: root, Agent: fakeAgent(t)}); err == nil {
		t.Error("install followed a symlink out of the image")
	}
	if ents, _ := os.ReadDir(outside); len(ents) != 0 {
		t.Errorf("wrote outside the root: %v", ents)
	}
}

func TestFailureRollsBack(t *testing.T) {
	root := guest(t, debianish, "usr/lib/systemd/system", "etc/systemd/system")
	// A plain file where the wants directory must go makes the last step fail.
	os.WriteFile(filepath.Join(root, "etc/systemd/system/multi-user.target.wants"), nil, 0o644)
	before := tree(t, root)
	if _, err := Install(Options{Root: root, Agent: fakeAgent(t)}); err == nil {
		t.Fatal("expected failure")
	}
	if strings.Join(before, "\n") != strings.Join(tree(t, root), "\n") {
		t.Errorf("failed install left files: %v", tree(t, root))
	}
}

func TestFailedUpgradeKeepsTheEarlierInstall(t *testing.T) {
	root := guest(t, debianish, "usr/lib/systemd/system", "etc/systemd/system", "etc/rc2.d")
	if _, err := Install(Options{Root: root, Agent: fakeAgent(t)}); err != nil {
		t.Fatal(err)
	}
	before := tree(t, root)
	manifest, _ := os.ReadFile(filepath.Join(root, manifestPath))
	newer := filepath.Join(t.TempDir(), "agent")
	os.WriteFile(newer, append(staticELF(), "newer"...), 0o755)

	// Writing the second file fails, so nothing is replaced yet.
	unit := filepath.Join(root, "etc/systemd/system/scuro-agent.service")
	os.MkdirAll(unit+".scuro-new/x", 0o755)
	if _, err := Install(Options{Root: root, Agent: newer}); err == nil {
		t.Fatal("expected failure")
	}
	os.RemoveAll(unit + ".scuro-new")
	if got := tree(t, root); strings.Join(before, "\n") != strings.Join(got, "\n") {
		t.Fatalf("before %v\nafter  %v", before, got)
	}
	if b, _ := os.ReadFile(filepath.Join(root, manifestPath)); string(b) != string(manifest) {
		t.Fatalf("manifest changed: %s", b)
	}
	if b, _ := os.ReadFile(filepath.Join(root, binPath)); string(b) != string(staticELF()) {
		t.Fatal("the agent was replaced")
	}

	// A later step fails: the list has the checksum of the agent that is there.
	os.Remove(unit)
	os.MkdirAll(filepath.Join(unit, "x"), 0o755)
	if _, err := Install(Options{Root: root, Agent: newer}); err == nil {
		t.Fatal("expected failure")
	}
	os.RemoveAll(unit)
	b, _ := os.ReadFile(filepath.Join(root, binPath))
	if _, sum, err := Status(root); err != nil || sum != fmt.Sprintf("%x", sha256.Sum256(b)) {
		t.Fatalf("status: %s, %v", sum, err)
	}
	if _, err := Install(Options{Root: root, Agent: newer}); err != nil {
		t.Fatalf("again: %v", err)
	}
	if got := tree(t, root); strings.Join(before, "\n") != strings.Join(got, "\n") {
		t.Fatalf("before %v\nafter  %v", before, got)
	}
}

func TestUpgradeRemovesWhatItNoLongerNeeds(t *testing.T) {
	root := guest(t, debianish, "usr/lib/systemd/system", "etc/systemd/system", "etc/init.d")
	before := tree(t, root)
	if _, err := Install(Options{Root: root, Agent: fakeAgent(t), Config: "scuro.e2e=on\n"}); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(Options{Root: root, Agent: fakeAgent(t), Init: SysV}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"etc/systemd/system/scuro-agent.service", "etc/systemd/system/multi-user.target.wants"} {
		if _, err := os.Lstat(filepath.Join(root, p)); err == nil {
			t.Errorf("%s is still there", p)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(root, confPath)); string(b) != "scuro.e2e=on\n" {
		t.Errorf("the settings are now %q", b)
	}
	if _, err := Remove(root, false); err != nil {
		t.Fatal(err)
	}
	if after := tree(t, root); strings.Join(before, "\n") != strings.Join(after, "\n") {
		t.Errorf("before %v\nafter  %v", before, after)
	}
}

func TestFailedListKeepsTheFilesOfTheEarlierInstall(t *testing.T) {
	root := guest(t, debianish, "usr/lib/systemd/system", "etc/systemd/system", "etc/init.d")
	if _, err := Install(Options{Root: root, Agent: fakeAgent(t)}); err != nil {
		t.Fatal(err)
	}
	before := tree(t, root)
	blocked := filepath.Join(root, manifestPath+".scuro-new")
	os.MkdirAll(filepath.Join(blocked, "x"), 0o755)
	if _, err := Install(Options{Root: root, Agent: fakeAgent(t), Init: SysV}); err == nil {
		t.Fatal("expected failure")
	}
	os.RemoveAll(blocked)
	if got := tree(t, root); strings.Join(before, "\n") != strings.Join(got, "\n") {
		t.Fatalf("before %v\nafter  %v", before, got)
	}
}

func TestDamagedManifestIsRefused(t *testing.T) {
	for _, m := range []string{"{", `{"version":1,"agent_sha256":"abc"}`, `{"version":1,"files":["../x"]}`} {
		root := guest(t, debianish, "usr/lib/systemd/system", "opt/scuro")
		os.WriteFile(filepath.Join(root, manifestPath), []byte(m), 0o644)
		if _, err := Install(Options{Root: root, Agent: fakeAgent(t)}); err == nil {
			t.Errorf("%s: installed", m)
		}
		var out, errOut strings.Builder
		if rc := CLI("scuro agent", true, []string{"status", "-root", root}, &out, &errOut, testUI); rc != 1 {
			t.Errorf("%s: status %d, %s", m, rc, out.String())
		}
	}
}

func TestConfigValidation(t *testing.T) {
	if err := ValidateConfig("# comment\nscuro.trust=abc scuro.e2e=on\n"); err != nil {
		t.Error(err)
	}
	if ValidateConfig("scuro.x=\"y") == nil || ValidateConfig("init=/bin/sh") == nil {
		t.Error("bad config accepted")
	}
}
