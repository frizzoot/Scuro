package imagebuild

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"scuro/internal/arch"
)

func TestPortableBuilderSpec(t *testing.T) {
	d := Defaults{Release: "trixie", Snapshot: "20261227T000000Z", Packages: []string{"curl", "ca-certificates"}}
	input := Spec{Name: "demo", Workload: "workbench", LoginHome: "/scratch", Packages: []string{"git", "curl"}}
	got, err := portableBuilderSpec(input, d)
	if err != nil {
		t.Fatal(err)
	}
	if got.Kernel != "cpu" || got.Release != d.Release || got.Snapshot != d.Snapshot ||
		got.Workload != "images/workbench/workload.json" ||
		!slices.Equal(got.Packages, []string{"curl", "ca-certificates", "git"}) {
		t.Fatalf("resolved inputs: %+v", got)
	}
	if !slices.Equal(input.Packages, []string{"git", "curl"}) {
		t.Fatal("modified input packages")
	}

	for _, tc := range []struct {
		name string
		edit func(*Spec)
	}{
		{"host kernel", func(s *Spec) { s.Kernel = "/usr/lib/kernel" }},
		{"dotted name", func(s *Spec) { s.Name = "demo.img" }},
		{"GPU", func(s *Spec) { s.NVIDIA = "600.1.1" }},
		{"mutable root", func(s *Spec) { s.System = &SystemSpec{} }},
		{"file", func(s *Spec) { s.Files = []File{{Src: "/host", Dest: "/guest"}} }},
		{"tree", func(s *Spec) { s.Trees = []string{"${HOME}/tree"} }},
		{"absolute workload", func(s *Spec) { s.Workload = "/tmp/workload.json" }},
		{"relative alias", func(s *Spec) { s.Workload = "images/base/../workbench/workload.json" }},
		{"expanded workload", func(s *Spec) { s.Workload = "~/workload.json" }},
		{"other archive component", func(s *Spec) { s.Repos = []string{"non-free"} }},
		{"wrong login home", func(s *Spec) { s.LoginHome = "/tmp" }},
		{"external sources", func(s *Spec) { s.Needs = &Needs{Sources: []string{"example.org"}} }},
		{"invalid date", func(s *Spec) { s.Snapshot = "20260230T000000Z" }},
		{"wrong release", func(s *Spec) { s.Release = "trixie/foo" }},
		{"package version", func(s *Spec) { s.Packages = []string{"curl=1"} }},
		{"package option", func(s *Spec) { s.Packages = []string{"--allow-unauthenticated"} }},
		{"oversized package list", func(s *Spec) {
			for i := 0; i < 257; i++ {
				s.Packages = append(s.Packages, fmt.Sprintf("pkg-%d", i))
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := input
			tc.edit(&got)
			if _, err := portableBuilderSpec(got, d); err == nil {
				t.Fatal("accepted unsupported builder input")
			}
		})
	}
}

func TestReadBuilderWorkloadKeepsPathsInRecipeRoot(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "images/base")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "workload.json")
	const workload = `{"argv":["/usr/bin/sleep","infinity"],"uid":1000,"gid":1000}`
	outside := filepath.Join(t.TempDir(), "workload.json")
	if err := os.WriteFile(outside, []byte(workload), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, path); err != nil {
		t.Fatal(err)
	}
	if _, err := readBuilderWorkload(root, "images/base/workload.json"); err == nil {
		t.Fatal("followed a workload symlink")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(workload), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := readBuilderWorkload(root, "images/base/workload.json"); err != nil || got.UID != 1000 {
		t.Fatalf("read packaged workload: %v %v", got, err)
	}
	if err := os.WriteFile(path, []byte(strings.Repeat(" ", 64<<10+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBuilderWorkload(root, "images/base/workload.json"); err == nil {
		t.Fatal("read an oversized workload")
	}
}

func TestResolveBuilderRequiresVerifiedKernel(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "images/mkosi"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "images/base"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "images/mkosi/mkosi.conf"),
		[]byte("Release=trixie\nSnapshot=20261227T000000Z\nSourceDateEpoch=1798329600\nPackages=\n    curl\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "images/base/workload.json"),
		[]byte(`{"argv":["/usr/bin/sleep","infinity"],"uid":1000,"gid":1000,"writable_paths":["/var/lib/app"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	b := &Builder{Root: root}
	spec := Spec{Name: "base", Kernel: "cpu", Workload: "base"}
	prev, err := b.ResolveBuilderPreview(spec)
	if err != nil {
		t.Fatal(err)
	}
	if prev.BuilderWorkload == nil || !prev.Needs.Scratch || prev.Workload != "" {
		t.Fatalf("unexpected preview resolved state: %+v", prev)
	}
	if prev.BuilderSource != "https://snapshot.debian.org/archive/debian/20261227T000000Z/" ||
		prev.BuilderSecuritySource != "https://snapshot.debian.org/archive/debian-security/20261227T000000Z/" {
		t.Fatalf("builder archives: %q and %q", prev.BuilderSource, prev.BuilderSecuritySource)
	}
	sid := spec
	sid.Release = "sid"
	if r, err := b.ResolveBuilderPreview(sid); err != nil || r.BuilderSecuritySource != "" {
		t.Fatalf("sid has no archive for security updates: %+v, %v", r, err)
	}
	// The recipe names the other processor, so that a later build has it too.
	t.Cleanup(arch.SetHost("amd64"))
	arm := spec
	arm.Architecture = "arm64"
	if r, err := b.ResolveBuilderPreview(arm); err != nil || r.Spec.Architecture != "arm64" || r.Spec.Programs() != "arm64" {
		t.Fatalf("programs for ARM: %+v, %v", r, err)
	}
	if _, err := b.Resolve(&arm); err == nil || !strings.Contains(err.Error(), "isolated builder") {
		t.Fatalf("mkosi cannot build programs for ARM: %v", err)
	}
	arch.SetHost("arm64")
	if r, err := b.ResolveBuilderPreview(arm); err != nil || r.Spec.Programs() != "" {
		t.Fatalf("an ARM computer builds its own programs: %+v, %v", r, err)
	}
	arm.Architecture = "amd64"
	if _, err := b.ResolveBuilderPreview(arm); err == nil || !strings.Contains(err.Error(), `programs for "amd64"`) {
		t.Fatalf("x86 programs on an ARM computer: %v", err)
	}
	arch.SetHost("amd64")
	// When no verified managed CPU kernel is installed on the host, the live
	// resolver must fail even though the preview succeeded.
	if prev.KernelProblem != "" {
		if _, err := b.ResolveBuilder(spec); err == nil {
			t.Fatal("ResolveBuilder succeeded without a verified signed CPU kernel")
		}
	}
}
