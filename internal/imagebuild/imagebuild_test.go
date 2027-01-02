package imagebuild

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"scuro/internal/imagefiles"
	"scuro/internal/packageinventory"
)

func TestParseSpecStrict(t *testing.T) {
	good := `{"version":1,"name":"x","kernel":"k","packages":["curl"]}`
	s, err := ParseSpec([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{"name":"x","kernel":"k","surprise":1}`,
		`{"name":"x","kernel":"k"} {}`,
		`not json`,
	} {
		if _, err := ParseSpec([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if _, err := ParseSpec(make([]byte, MaxSpecSize+1)); err == nil {
		t.Error("accepted oversized spec")
	}
}

func TestValidate(t *testing.T) {
	ok := Spec{Name: "pi-box", Kernel: "k"}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	cases := map[string]Spec{
		"name":    {Name: "Bad Name", Kernel: "k"},
		"kernel":  {Name: "a"},
		"package": {Name: "a", Kernel: "k", Packages: []string{"x;rm"}},
		"repo":    {Name: "a", Kernel: "k", Repos: []string{"../x"}},
		"nvidia":  {Name: "a", Kernel: "k", NVIDIA: "5x"},
		"dest":    {Name: "a", Kernel: "k", Files: []File{{Src: "/a", Dest: "/../etc"}}},
		"sha":     {Name: "a", Kernel: "k", Files: []File{{Src: "/a", Dest: "/b", SHA256: "zz"}}},
		"version": {Version: 2, Name: "a", Kernel: "k"},
		"release": {Name: "a", Kernel: "k", Release: "../x"},
		"snap":    {Name: "a", Kernel: "k", Snapshot: "yesterday"},
	}
	for n, s := range cases {
		if err := s.Validate(); err == nil {
			t.Errorf("%s: accepted", n)
		}
	}
}

func TestExpandPath(t *testing.T) {
	t.Setenv("HOME", "/home/u")
	t.Setenv("M", "/models")
	for in, want := range map[string]string{
		"~/k":                    "/home/u/k",
		"${M}/x":                 "/models/x",
		"rel/x":                  "/root/rel/x",
		"/abs/x":                 "/abs/x",
		"${HOME}/k/z":            "/home/u/k/z",
		"${NOPE_UNSET_Y:-~/d}/x": "/home/u/d/x",
		"${M:-/other}/x":         "/models/x",
	} {
		got, err := ExpandPath(in, "/root")
		if err != nil || got != want {
			t.Errorf("%s: got %q, %v; want %q", in, got, err, want)
		}
	}
	if _, err := ExpandPath("${NOPE_UNSET_X}/a", "/r"); err == nil {
		t.Error("unset variable accepted")
	}
}

func TestVersionLess(t *testing.T) {
	if !versionLess("550.163.01-2", "595.99.02-1") || versionLess("595.99.02-1", "550.163.01-2") {
		t.Error("bad order")
	}
	if !versionLess("595.99.02-2", "595.99.02-10") {
		t.Error("numbers must compare as numbers")
	}
}

func TestSnapshotVersion(t *testing.T) {
	idx := [][]byte{
		[]byte("Package: libcuda1\nVersion: 595.99.02-1\n\nPackage: other\nVersion: 595.99.02-9\n"),
		[]byte("Package: libcuda1\nVersion: 595.99.02-2\nPackage: libcuda1\nVersion: 595.58.03-1\n"),
	}
	if got := snapshotVersion(idx, "libcuda1", "595.99.02"); got != "595.99.02-2" {
		t.Errorf("got %q", got)
	}
	if got := snapshotVersion(idx, "libcuda1", "595.1"); got != "" {
		t.Errorf("got %q", got)
	}
}

func TestParseVerity(t *testing.T) {
	h, s := parseVerity("VERITY header information\nSalt:   abcd\nRoot hash:      ff00\n")
	if h != "ff00" || s != "abcd" {
		t.Errorf("%q %q", h, s)
	}
}

// fakeRunner plays the external tools: it records every command and makes the
// files the real programs would.
type fakeRunner struct {
	t    *testing.T
	root string
	cmds []string
}

func (f *fakeRunner) Run(c Cmd) error {
	line := strings.Join(c.Argv, " ")
	if c.Sudo {
		line = "sudo " + line
	}
	f.cmds = append(f.cmds, line)
	if strings.HasSuffix(c.Argv[0], "/scuro-helper") && len(c.Argv) > 1 && c.Argv[1] == "publish-image" {
		_, err := io.Copy(io.Discard, c.Stdin)
		return err
	}
	switch filepath.Base(c.Argv[0]) {
	case "test":
		return fmt.Errorf("no")
	case "grep":
		return fmt.Errorf("no")
	case "mkosi":
		dir := filepath.Join(c.Dir, "mkosi.output", "rootfs", "etc", "scuro")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dir, "workload.json"), []byte(`{"argv":["/usr/bin/curl"]}`), 0o644)
	case "head":
		data, err := os.ReadFile(c.Argv[len(c.Argv)-1])
		if err != nil {
			return err
		}
		_, err = c.Stdout.Write(data)
		return err
	case "scuro-helper":
		if len(c.Argv) == 4 && c.Argv[1] == "add-files" {
			plan, err := imagefiles.Read(c.Stdin)
			if err != nil {
				return err
			}
			return imagefiles.Add(c.Argv[3], plan)
		}
		if len(c.Argv) < 2 || c.Argv[1] != "inventory" {
			break
		}
		inv, err := packageinventory.FromDPKG(strings.NewReader("Package: libc6\nStatus: install ok installed\nVersion: 2.42-1\nArchitecture: amd64\n"))
		if err != nil {
			return err
		}
		data, err := packageinventory.Encode(inv)
		if err != nil {
			return err
		}
		_, err = c.Stdout.Write(data)
		return err
	case "mkfs.erofs":
		if slices.Equal(c.Argv, []string{"mkfs.erofs", "--help"}) {
			return nil
		}
		return os.WriteFile(c.Argv[len(c.Argv)-2], []byte("erofs-data"), 0o644)
	case "veritysetup":
		fmt.Fprint(c.Stdout, "Salt: "+strings.TrimPrefix(c.Argv[4], "--salt=")+"\nRoot hash: deadbeef\n")
	}
	return nil
}

func newTree(t *testing.T) (root string, k string) {
	root = t.TempDir()
	for _, d := range []string{"images/mkosi", "bin"} {
		os.MkdirAll(filepath.Join(root, d), 0o755)
	}
	os.WriteFile(filepath.Join(root, "images/mkosi/mkosi.conf"), []byte("[Distribution]\nDistribution=debian\nRelease=trixie\nSnapshot=20261103T182726Z\n"), 0o644)
	os.WriteFile(filepath.Join(root, "bin/scuro-agent"), []byte("agent"), 0o755)
	k = filepath.Join(root, "vmlinuz")
	os.WriteFile(k, []byte("kernel"), 0o644)
	return root, k
}

func TestBuildCommands(t *testing.T) {
	root, kernel := newTree(t)
	prog := filepath.Join(root, "prog")
	os.WriteFile(prog, []byte("p"), 0o755)
	sum := sha256.Sum256([]byte("p"))
	fr := &fakeRunner{t: t, root: root}
	signed := ""
	b := &Builder{Root: root, Run: fr, Install: true, InstallDir: "/inst/images", MinReleaseDir: "/inst/min-release",
		Sign: func(dir, name string) error { signed = dir + " " + name; return fakeSign(dir, name) }}
	s := &Spec{Name: "demo", Kernel: kernel, Packages: []string{"curl", "git"}, Repos: []string{"non-free"},
		Files: []File{{Src: prog, Dest: "/usr/lib/scuro/prog", SHA256: hex.EncodeToString(sum[:])}}, LoginHome: "/scratch"}
	if err := b.Build(s); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(fr.cmds, "\n")
	for _, want := range []string{
		"make build",
		"sudo mkosi -f --clean-package-metadata=no --repositories=non-free --package=curl --package=git --cache-directory=/var/cache/mkosi/scuro --cache-key=trixie-20261103T182726Z-non-free build",
		"sudo tee -a " + root + "/images/mkosi/mkosi.output/rootfs/etc/passwd",
		"sudo " + root + "/bin/scuro-helper add-files -root " + root + "/images/mkosi/mkosi.output/rootfs",
		"sudo mkfs.erofs -T0 -U 00000000-0000-0000-0000-000000000000 --all-root",
		"sudo " + root + "/bin/scuro-helper publish-image -name demo -images /inst/images -min-release /inst/min-release",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing command %q in:\n%s", want, all)
		}
	}
	if signed != root+"/build/images/demo demo" {
		t.Errorf("signed %q", signed)
	}
	if rel, _ := os.ReadFile(filepath.Join(root, "build/images/demo/release")); string(rel) != "7\n" {
		t.Errorf("release file %q", rel)
	}
	m, _ := os.ReadFile(filepath.Join(root, "build/images/demo/manifest.json"))
	if !strings.Contains(string(m), `"root_hash": "deadbeef"`) || !strings.Contains(string(m), `"data_blocks": 1,`) {
		t.Errorf("manifest: %s", m)
	}
	if !strings.Contains(string(m), `"inventory_sha256":`) {
		t.Fatal("native build omitted signed inventory binding")
	}
	capture := strings.Index(all, "/bin/scuro-helper inventory -root ")
	if b, err := os.ReadFile(filepath.Join(root, "images/mkosi/mkosi.output/rootfs/usr/lib/scuro/prog")); err != nil || string(b) != "p" {
		t.Errorf("the program in the image is %q, %v", b, err)
	}
	if capture < strings.Index(all, "/bin/scuro-helper add-files -root ") || capture > strings.Index(all, "sudo mkfs.erofs") {
		t.Fatal("inventory capture must follow file additions and precede root assembly")
	}
}

// The caller can look again at what the user agreed to, after a build of some minutes.
func TestBeforePublishStopsTheInstallation(t *testing.T) {
	root, kernel := newTree(t)
	fr := &fakeRunner{t: t, root: root}
	signed := false
	b := &Builder{Root: root, Run: fr, Install: true, InstallDir: "/inst/images", MinReleaseDir: "/inst/min-release",
		Sign:          func(dir, name string) error { signed = true; return fakeSign(dir, name) },
		BeforePublish: func() error { return errors.New("the recipe changed") },
		Published: func(string, string) func(error) {
			t.Error("recorded a build that is not installed")
			return func(error) {}
		}}
	if err := b.Build(&Spec{Name: "demo", Kernel: kernel}); err == nil || err.Error() != "the recipe changed" || !signed {
		t.Errorf("signed %t, %v", signed, err)
	}
	if all := strings.Join(fr.cmds, "\n"); strings.Contains(all, "publish-image") {
		t.Errorf("installed the image:\n%s", all)
	}
}

func TestInventoryCaptureFailureNeverAssembles(t *testing.T) {
	root, kernel := newTree(t)
	fr := &fakeRunner{t: t, root: root}
	b := &Builder{Root: root, Run: runnerFunc(func(c Cmd) error {
		if filepath.Base(c.Argv[0]) == "scuro-helper" && len(c.Argv) > 1 && c.Argv[1] == "inventory" {
			return fmt.Errorf("capture failed")
		}
		return fr.Run(c)
	}), Sign: func(string, string) error { t.Fatal("signed without inventory"); return nil }}
	if err := b.Build(&Spec{Name: "fail", Kernel: kernel}); err == nil {
		t.Fatal("accepted inventory capture failure")
	}
	if strings.Contains(strings.Join(fr.cmds, "\n"), "mkfs.erofs") {
		t.Fatal("assembled without inventory")
	}
}

func TestBuildPublicRuntimePathsWithPrivateUmask(t *testing.T) {
	// umask is process-wide. Reproduce the acceptance runner's private file
	// policy in a child rather than changing the rest of the test process.
	if os.Getenv("SCURO_TEST_PRIVATE_IMAGE_UMASK") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestBuildPublicRuntimePathsWithPrivateUmask$")
		cmd.Env = append(os.Environ(), "SCURO_TEST_PRIVATE_IMAGE_UMASK=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("private-umask build: %v\n%s", err, out)
		}
		return
	}
	old := syscall.Umask(0077)
	defer syscall.Umask(old)
	root, kernel := newTree(t)
	private := filepath.Join(root, "images/mkosi/mkosi.extra/etc/scuro")
	if err := os.MkdirAll(private, 0700); err != nil {
		t.Fatal(err)
	}
	b := &Builder{Root: root, Run: &fakeRunner{t: t, root: root}, Sign: fakeSign}
	if err := b.Build(&Spec{Name: "private-umask", Kernel: kernel}); err != nil {
		t.Fatal(err)
	}
	extra := filepath.Join(root, "images/mkosi/mkosi.extra")
	for _, rel := range []string{".", "usr", "usr/lib", "usr/lib/scuro", "usr/lib/scuro/agent"} {
		info, err := os.Stat(filepath.Join(extra, rel))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0755 {
			t.Errorf("guest runtime path %s has mode %04o; workload users need read/traverse access", rel, info.Mode().Perm())
		}
	}
	for _, path := range []string{root, private} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0700 {
			t.Errorf("private path %s was relaxed to %04o", path, info.Mode().Perm())
		}
	}
}

func TestBuildSaltIsDeterministic(t *testing.T) {
	salts := map[string]bool{}
	for i := 0; i < 2; i++ {
		root, kernel := newTree(t)
		fr := &fakeRunner{t: t, root: root}
		b := &Builder{Root: root, Run: fr, Sign: fakeSign}
		if err := b.Build(&Spec{Name: "demo", Kernel: kernel}); err != nil {
			t.Fatal(err)
		}
		m, _ := os.ReadFile(filepath.Join(root, "build/images/demo/manifest.json"))
		salts[string(m)] = true
	}
	if len(salts) != 1 {
		t.Error("same input gave different manifests")
	}
}

// A program that changes after its checksum was checked, during the long
// package step, never gets into an image.
func TestBuildChecksTheBytesThatItCopies(t *testing.T) {
	root, kernel := newTree(t)
	prog := filepath.Join(root, "prog")
	os.WriteFile(prog, []byte("p"), 0o755)
	sum := sha256.Sum256([]byte("p"))
	fr := &fakeRunner{t: t, root: root}
	b := &Builder{Root: root, Sign: fakeSign, Run: runnerFunc(func(c Cmd) error {
		if c.Argv[0] == "mkosi" {
			os.WriteFile(prog, []byte("other"), 0o755)
		}
		return fr.Run(c)
	})}
	err := b.Build(&Spec{Name: "demo", Kernel: kernel, Files: []File{{Src: prog, Dest: "/usr/bin/prog", SHA256: hex.EncodeToString(sum[:])}}})
	if err == nil || !strings.Contains(err.Error(), "checksum") || strings.Contains(strings.Join(fr.cmds, "\n"), "mkfs.erofs") {
		t.Fatalf("got %v", err)
	}
}

func TestAssembleRefusesABadName(t *testing.T) {
	root := t.TempDir()
	keep := filepath.Join(root, "build", "keep")
	os.MkdirAll(keep, 0o755)
	b := &Builder{Root: root, Run: &fakeRunner{t: t, root: root}, Sign: fakeSign}
	for _, name := range []string{"", ".", "..", "../keep", "a/b"} {
		if err := b.Assemble(root, name, "k"); err == nil {
			t.Errorf("%q: accepted", name)
		}
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal(err)
	}
}

func TestResolveChecksumMismatch(t *testing.T) {
	root, kernel := newTree(t)
	prog := filepath.Join(root, "prog")
	os.WriteFile(prog, []byte("p"), 0o755)
	b := &Builder{Root: root}
	_, err := b.Resolve(&Spec{Name: "a", Kernel: kernel, Files: []File{{Src: prog, Dest: "/p", SHA256: strings.Repeat("0", 64)}}})
	if err == nil || !strings.Contains(err.Error(), "checksum") {
		t.Errorf("got %v", err)
	}
	if _, err := b.Resolve(&Spec{Name: "a", Kernel: kernel, NVIDIA: "595.99.02"}); err == nil || !strings.Contains(err.Error(), "build-nvidia-modules") {
		t.Errorf("got %v", err)
	}
}

func TestNVIDIAVersions(t *testing.T) {
	root := t.TempDir()
	d := filepath.Join(root, "build/nvidia/595.99.02")
	os.MkdirAll(d, 0o755)
	os.WriteFile(filepath.Join(d, "nvidia.ko"), nil, 0o644)
	os.WriteFile(filepath.Join(d, "nvidia-uvm.ko"), nil, 0o644)
	os.MkdirAll(filepath.Join(root, "build/nvidia/580.1"), 0o755) // incomplete
	if got := NVIDIAVersions(root); len(got) != 1 || got[0] != "595.99.02" {
		t.Errorf("got %v", got)
	}
}

func TestDownloadRetries(t *testing.T) {
	root := t.TempDir()
	n := 0
	b := &Builder{Root: root, Sleep: func(time.Duration) {}, Fetch: func(string) ([]byte, error) {
		n++
		return nil, fmt.Errorf("503")
	}}
	_, err := b.downloadGzip("http://x/Packages.gz")
	if err == nil || n != 6 {
		t.Errorf("err %v after %d tries", err, n)
	}
}

func TestBuildSnapshot(t *testing.T) {
	root, kernel := newTree(t)
	fr := &fakeRunner{t: t, root: root}
	b := &Builder{Root: root, Run: fr, Sign: fakeSign}
	s := &Spec{Name: "deb", Kernel: kernel, Snapshot: "20261103T000000Z", Packages: []string{"curl"}}
	if err := b.Build(s); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(fr.cmds, "\n")
	// 20261103T000000Z is 1793664000 seconds after the epoch.
	want := "sudo mkosi -f --clean-package-metadata=no --snapshot=20261103T000000Z --source-date-epoch=1793664000 --package=curl --cache-directory=/var/cache/mkosi/scuro --cache-key=trixie-20261103T000000Z build"
	if !strings.Contains(all, want) {
		t.Errorf("missing %q in:\n%s", want, all)
	}
	// Without a snapshot the build says so and is keyed by date, not a fixed pin.
	os.WriteFile(filepath.Join(root, "images/mkosi/mkosi.conf"), []byte("[Distribution]\nDistribution=debian\nRelease=trixie\n"), 0o644)
	var warned string
	b.Log.Warn = func(f string, a ...any) { warned = fmt.Sprintf(f, a...) }
	fr.cmds = nil
	if err := b.Build(&Spec{Name: "deb", Kernel: kernel}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(warned, "NOT reproducible") {
		t.Errorf("no reproducibility warning: %q", warned)
	}
	os.RemoveAll(filepath.Join(root, "images/mkosi"))
	if _, err := b.Resolve(&Spec{Name: "x", Kernel: kernel}); err == nil {
		t.Error("resolved without a mkosi config")
	}
}

// fakeSign stands in for scuro image sign -dir: it gives the manifest a release.
func fakeSign(dir, _ string) error {
	p := filepath.Join(dir, "manifest.json")
	m, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.sig"), []byte("signature"), 0o644); err != nil {
		return err
	}
	return os.WriteFile(p, []byte(strings.Replace(string(m), `"version": 1,`, `"version": 3, "release": 7,`, 1)), 0o644)
}

func TestBuildFailsWhenSignerGivesNoRelease(t *testing.T) {
	root, kernel := newTree(t)
	b := &Builder{Root: root, Run: &fakeRunner{t: t, root: root}, Sign: func(string, string) error { return nil }}
	if err := b.Build(&Spec{Name: "demo", Kernel: kernel}); err == nil || !strings.Contains(err.Error(), "no release") {
		t.Fatalf("err = %v", err)
	}
}

func TestRootTarOwnershipUsesStreamingEROFS(t *testing.T) {
	root, kernel := newTree(t)
	underlying := &fakeRunner{t: t, root: root}
	var received string
	run := runnerFunc(func(c Cmd) error {
		if c.Argv[0] == "mkfs.erofs" && len(c.Argv) == 2 && c.Argv[1] == "--help" {
			fmt.Fprint(c.Stderr, "--tar=[fi]")
			return nil
		}
		if c.Argv[0] == "mkfs.erofs" {
			if c.Sudo {
				t.Fatal("OCI tar conversion ran with root privileges")
			}
			if strings.Contains(strings.Join(c.Argv, " "), "--all-root") {
				t.Fatal("squashed OCI ownership")
			}
			if !strings.Contains(strings.Join(c.Argv, " "), "--tar=f") {
				t.Fatal("missing tar input mode")
			}
			data, err := io.ReadAll(c.Stdin)
			if err != nil {
				return err
			}
			received = string(data)
			return os.WriteFile(c.Argv[len(c.Argv)-1], []byte("raw"), 0o644)
		}
		return underlying.Run(c)
	})
	b := Builder{Root: root, Run: run, RootTar: func(w io.Writer) error { _, err := io.WriteString(w, "sanitized tar"); return err }, Sign: func(dir, name string) error { return fakeSign(dir, name) }}
	if err := b.Assemble(root, "demo", kernel); err != nil {
		t.Fatal(err)
	}
	if received != "sanitized tar" {
		t.Fatalf("lost tar stream: %q", received)
	}
}

type runnerFunc func(Cmd) error

func (f runnerFunc) Run(c Cmd) error { return f(c) }

func TestStreamPropagatesProducerAndEarlyToolFailure(t *testing.T) {
	produceErr := errors.New("producer failed")
	err := runStream(runnerFunc(func(c Cmd) error { _, err := io.Copy(io.Discard, c.Stdin); return err }), Cmd{}, func(w io.Writer) error { io.WriteString(w, "partial"); return produceErr })
	if !errors.Is(err, produceErr) {
		t.Fatalf("lost producer failure: %v", err)
	}
	toolErr := errors.New("tool failed")
	err = runStream(runnerFunc(func(Cmd) error { return toolErr }), Cmd{}, func(w io.Writer) error { _, err := io.WriteString(w, strings.Repeat("x", 1<<20)); return err })
	if !errors.Is(err, toolErr) {
		t.Fatalf("lost tool failure: %v", err)
	}
}

func TestPackagedBuilderUsesShippedPrograms(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"bin", "release"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "release", "cpu.tar"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"scuro-agent", "scuro-helper"} {
		if err := os.WriteFile(filepath.Join(root, "bin", name), nil, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	b := &Builder{Root: root, Run: runnerFunc(func(c Cmd) error {
		t.Fatalf("prebuilt tools should avoid running %v", c.Argv)
		return nil
	})}
	if err := b.PreparePrograms(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(root, "bin", "scuro-agent")); err != nil {
		t.Fatal(err)
	}
	if err := b.PreparePrograms(); err == nil || !strings.Contains(err.Error(), "scuro-agent") {
		t.Fatalf("expected missing bundled agent, got %v", err)
	}
}

// An upgrade of several images builds the programs once.
func TestBuildUsesProgramsThatAreReady(t *testing.T) {
	root, kernel := newTree(t)
	fr := &fakeRunner{t: t, root: root}
	b := &Builder{Root: root, Run: fr, Sign: fakeSign, ProgramsReady: true}
	if err := b.Build(&Spec{Name: "demo", Kernel: kernel}); err != nil {
		t.Fatal(err)
	}
	if all := strings.Join(fr.cmds, "\n"); strings.Contains(all, "make build") {
		t.Errorf("the programs were built again:\n%s", all)
	}
}

func TestResolveNeeds(t *testing.T) {
	root, kernel := newTree(t)
	b := &Builder{Root: root}
	w := filepath.Join(root, "workload.json")
	os.WriteFile(w, []byte(`{"argv":["/bin/x"],"uid":1000,"gid":1000,"writable_paths":["/var/lib/x"]}`), 0o644)
	r, err := b.Resolve(&Spec{Name: "a", Kernel: kernel, Workload: w})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Needs.Scratch || r.Needs.Vault {
		t.Errorf("writable paths: %+v", r.Needs)
	}
	r, err = b.Resolve(&Spec{Name: "a", Kernel: kernel, Needs: &Needs{Vault: true}})
	if err != nil || !r.Needs.Vault || r.Needs.Scratch {
		t.Errorf("declared: %+v %v", r, err)
	}
}

func TestPublishCanLeaveTheMinimumRelease(t *testing.T) {
	root, _ := newTree(t)
	fr := &fakeRunner{t: t, root: root}
	b := &Builder{Root: root, Run: fr, InstallDir: "/inst/images", MinReleaseDir: "/inst/min-release", Helper: "/usr/bin/scuro-helper", DeferMinRelease: true, Replaces: "sha256:old", Publisher: "key"}
	dir := t.TempDir()
	for _, name := range []string{"manifest.json", "manifest.sig", "vmlinuz", "root.raw"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.Publish(dir, "demo"); err != nil {
		t.Fatal(err)
	}
	if want := "sudo /usr/bin/scuro-helper publish-image -name demo -images /inst/images -min-release /inst/min-release -defer-min-release -replaces sha256:old -publisher key"; len(fr.cmds) != 1 || !strings.HasPrefix(fr.cmds[0], want) {
		t.Errorf("%q", fr.cmds)
	}
}

// A build in a user's state directory names the installed helper. It, and never a
// program in the build directory, runs with sudo for the inventory and the
// publication.
func TestBuildUsesTheNamedHelper(t *testing.T) {
	root, kernel := newTree(t)
	fr := &fakeRunner{t: t, root: root}
	b := &Builder{Root: root, Run: fr, Install: true, InstallDir: "/inst/images", MinReleaseDir: "/inst/min-release",
		Helper: "/usr/libexec/scuro/scuro-helper", Sign: fakeSign}
	if err := b.Build(&Spec{Name: "demo", Kernel: kernel}); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(fr.cmds, "\n")
	for _, want := range []string{
		"sudo /usr/libexec/scuro/scuro-helper inventory -root ",
		"sudo /usr/libexec/scuro/scuro-helper publish-image -name demo -images /inst/images -min-release /inst/min-release",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing command %q in:\n%s", want, all)
		}
	}
	if strings.Contains(all, root+"/bin/scuro-helper") {
		t.Errorf("ran the helper from the build directory:\n%s", all)
	}

	b.Helper = "bin/scuro-helper"
	fr.cmds = nil
	if err := b.Build(&Spec{Name: "demo", Kernel: kernel}); err == nil || !strings.Contains(err.Error(), "not absolute") {
		t.Fatalf("a relative helper path was accepted: %v", err)
	}
	if len(fr.cmds) != 0 {
		t.Fatalf("ran commands before refusing a relative helper: %v", fr.cmds)
	}
}

// The manifest names the guest agent in the image, so scuro upgrade can tell
// whether the installed Scuro has another one.
func TestManifestNamesTheGuestAgent(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command on PATH")
	}
	root, kernel := newTree(t)
	src := filepath.Join(t.TempDir(), "main.go")
	if err := os.WriteFile(src, []byte("package main\n\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	agent := strings.Repeat("b", 64)
	stamp := "scuro.v1:v0.1.0:" + strings.Repeat("a", 40) + ":clean:" + agent
	if err := os.Remove(filepath.Join(root, "bin", "scuro-agent")); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(goBin, "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w -buildid="+stamp, "-o", filepath.Join(root, "bin", "scuro-agent"), src)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("fixture build: %v %s", err, out)
	}
	b := &Builder{Root: root, Run: &fakeRunner{t: t, root: root}, Sign: fakeSign}
	if err := b.Build(&Spec{Name: "demo", Kernel: kernel}); err != nil {
		t.Fatal(err)
	}
	m, _ := os.ReadFile(filepath.Join(root, "build/images/demo/manifest.json"))
	if !strings.Contains(string(m), `"agent_sha256": "`+agent+`"`) {
		t.Fatalf("manifest: %s", m)
	}
}

// A package has the pinned values of the mkosi config, and nothing to build with.
func TestPackageDefaults(t *testing.T) {
	conf := filepath.Join("..", "..", MkosiDir, "mkosi.conf")
	data, err := PackageDefaults(conf)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "images"), 0o755)
	path := filepath.Join(root, DefaultsFile)
	os.WriteFile(path, data, 0o644)
	got, err := LoadDefaults(root)
	if err != nil {
		t.Fatal(err)
	}
	want, err := LoadDefaults(filepath.Join("..", ".."))
	if err != nil || !reflect.DeepEqual(got, want) || len(got.Packages) == 0 {
		t.Fatalf("%+v, want %+v (%v)", got, want, err)
	}
	if at, err := time.Parse("20060102T150405Z", got.Snapshot); err != nil || at.Unix() != got.SourceDateEpoch {
		t.Errorf("SourceDateEpoch %d is not the time of the snapshot %s", got.SourceDateEpoch, got.Snapshot)
	}

	kernel := filepath.Join(root, "k")
	os.WriteFile(kernel, []byte("k"), 0o644)
	s := &Spec{Name: "x", Kernel: kernel}
	fr := &fakeRunner{}
	b := &Builder{Root: root, Run: fr}
	if _, err := b.Resolve(s); err != nil {
		t.Fatal(err)
	}
	if err := b.Build(s); !errors.Is(err, ErrPreviewOnly) || len(fr.cmds) != 0 {
		t.Fatalf("%v %q", err, fr.cmds)
	}
	for _, bad := range []string{`{}`, `{"version":1,"release":"trixie"}`, strings.Replace(string(data), `"release"`, `"other"`, 1)} {
		os.WriteFile(path, []byte(bad), 0o644)
		if _, err := LoadDefaults(root); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
