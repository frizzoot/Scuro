package cli

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/imagesig"
	"scuro/internal/kernelstore"
)

// fakeKernel writes a file with a Linux x86 boot header that carries version.
func fakeKernel(t *testing.T, path, version string) {
	t.Helper()
	b := make([]byte, 0x400)
	copy(b[0x202:], "HdrS")
	binary.LittleEndian.PutUint16(b[0x20e:], 0x100)
	copy(b[0x300:], version+" (scuro@scuro) #1 SMP\x00")
	os.MkdirAll(filepath.Dir(path), 0o755)
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestBzImageVersion(t *testing.T) {
	dir := t.TempDir()
	k := filepath.Join(dir, "vmlinuz")
	fakeKernel(t, k, "6.18.60")
	if v, err := bzImageVersion(k); err != nil || v != "6.18.60" {
		t.Fatalf("version %q, %v", v, err)
	}
	os.WriteFile(k, []byte("not a kernel"), 0o644)
	if _, err := bzImageVersion(k); err == nil {
		t.Fatal("a text file was accepted as a kernel")
	}
	os.WriteFile(k, make([]byte, 0x400), 0o644)
	if _, err := bzImageVersion(k); err == nil {
		t.Fatal("a file with no boot header was accepted")
	}
}

func TestVersionLess(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"6.18.9", "6.18.60", true}, {"6.18.60", "6.18.9", false}, {"6.18.60", "6.18.60", false}, {"6.18", "6.18.1", true}, {"6.12.80", "7.3.1", true}} {
		if got := app.VersionLess(c.a, c.b); got != c.want {
			t.Errorf("versionLess(%s, %s) = %v", c.a, c.b, got)
		}
	}
}

func TestKernelStatusFindsImagesOnAnOlderKernel(t *testing.T) {
	dir := t.TempDir()
	kdir, idir := filepath.Join(dir, "k"), filepath.Join(dir, "images")
	fakeKernel(t, filepath.Join(kdir, "vmlinuz-cpu"), "6.18.60-scuro-cpu")
	cpu := app.InspectKernel("cpu", filepath.Join(kdir, "vmlinuz-cpu"))
	cpu.Label = "managed"
	kernels := []app.KernelInfo{cpu, {Kind: "gpu", Path: "gpu", Error: "not found"}}
	if kernels[0].Error != "" || kernels[0].Version != "6.18.60-scuro-cpu" || kernels[1].Error == "" {
		t.Fatalf("kernels %+v", kernels)
	}
	image := func(name, version, sha, manifest string) {
		if version != "" {
			fakeKernel(t, filepath.Join(idir, name, "vmlinuz"), version)
		}
		os.MkdirAll(filepath.Join(idir, name), 0o755)
		if sha == "actual" {
			info, err := kernelstore.Inspect(filepath.Join(idir, name, "vmlinuz"))
			if err != nil {
				t.Fatal(err)
			}
			sha = info.SHA256
		}
		os.WriteFile(filepath.Join(idir, name, "manifest.json"), []byte(strings.ReplaceAll(manifest, "SHA", sha)), 0o644)
	}
	native := `{"kernel":"vmlinuz","kernel_sha256":"SHA"}`
	image("web", "6.18.60-scuro-cpu", kernels[0].SHA256, native)
	image("old", "6.18.41-scuro-cpu", "actual", native)
	image("other", "6.18.60-custom", "actual", native)
	image("imported", "", "", `{"boot":"disk","disk":{"size":1}}`)
	os.MkdirAll(filepath.Join(idir, ".install-x"), 0o755)

	got := map[string]app.ImageKernel{}
	list := app.ImageKernels(idir, kernels)
	for _, im := range list {
		got[im.Image] = im
	}
	if len(list) != 4 {
		t.Fatalf("images %+v", list)
	}
	for name, want := range map[string]string{"web": "current", "old": "older", "other": "different", "imported": "own"} {
		if got[name].State != want {
			t.Errorf("%s: state %q, want %q", name, got[name].State, want)
		}
	}
	if got["web"].Kind != "cpu" {
		t.Errorf("web matches kind %q", got["web"].Kind)
	}

	var b bytes.Buffer
	writeKernelStatus(&b, kernels, list, time.Now())
	for _, want := range []string{"6.18.60", "Not installed (optional)", "Built with an older kernel", "Current cpu kernel", "boots its own kernel"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, b.String())
		}
	}
}

func TestKernelUsage(t *testing.T) {
	var out, errb bytes.Buffer
	if rc := kernelCmd([]string{"explode"}, &out, &errb); rc != 2 || !strings.Contains(errb.String(), "scuro kernel ls") {
		t.Fatalf("rc %d, %q", rc, errb.String())
	}
}

func TestParseLongtermAndAdvice(t *testing.T) {
	doc := `{"releases":[{"moniker":"mainline","version":"7.4-rc2"},{"moniker":"longterm","version":"6.18.62"},
	 {"moniker":"longterm","version":"6.12.80"},{"moniker":"longterm","version":"6.18.62; rm -rf"},{"moniker":"stable","version":"7.3.4"}]}`
	lts, err := parseLongterm(strings.NewReader(doc))
	if err != nil || strings.Join(lts, " ") != "6.12.80 6.18.62" {
		t.Fatalf("longterm %v, %v", lts, err)
	}
	if a := kernelAdvice("6.18.62", lts); a != "" {
		t.Errorf("current kernel got advice %q", a)
	}
	if a := kernelAdvice("6.18.60", lts); !strings.Contains(a, "6.18.62") {
		t.Errorf("behind kernel: %q", a)
	}
	if a := kernelAdvice("7.3.1", lts); !strings.Contains(a, "not a current long-term") {
		t.Errorf("non-LTS kernel: %q", a)
	}
	if _, err := parseLongterm(strings.NewReader("<html>")); err == nil {
		t.Fatal("a page that is not JSON was accepted")
	}
}

func TestKernelBuildArguments(t *testing.T) {
	var out, errb bytes.Buffer
	for _, args := range [][]string{nil, {"both"}, {"cpu", "6.18;id"}, {"cpu", "6.18.1", "x"}} {
		if rc := kernelBuild(args, &out, &errb); rc != 2 {
			t.Errorf("build %v: rc %d, want 2", args, rc)
		}
	}
}

func TestDoctorKernelFindings(t *testing.T) {
	got := app.KernelFindings([]app.KernelInfo{
		{Kind: "cpu", Path: "/k/vmlinuz-cpu", Error: "not found"},
		{Kind: "gpu", Path: "/k/vmlinuz-gpu", Error: "not found"},
	})
	if len(got) != 1 || !strings.Contains(got[0].Msg, "no signed guest cpu kernel") || !strings.Contains(got[0].Hint, "scuro kernel build -install cpu") {
		t.Fatalf("findings %+v", got)
	}
	got = app.KernelFindings([]app.KernelInfo{{Kind: "cpu", Version: "6.18.60"}, {Kind: "gpu", Path: "/k/g", Error: "not a Linux kernel image (no boot header)"}})
	if len(got) != 2 || !strings.Contains(got[0].Msg, "6.18.60") || !strings.Contains(got[1].Msg, "cannot be verified") {
		t.Fatalf("findings %+v", got)
	}
}

func TestKernelLabels(t *testing.T) {
	dir := t.TempDir()
	fakeKernel(t, filepath.Join(dir, "vmlinuz-cpu"), "6.18.60-scuro-cpu")
	fakeKernel(t, filepath.Join(dir, "vmlinuz-gpu"), "6.18.60")
	fakeKernel(t, filepath.Join(dir, "mine"), "7.3.1-scuro-cpu")
	k := app.ListManagedKernels(dir, filepath.Join(dir, "mine"), func(kind string) (*kernelstore.Info, error) {
		if kind == "gpu" {
			return nil, kernelstore.ErrNotInstalled
		}
		observed, err := kernelstore.Inspect(filepath.Join(dir, "vmlinuz-cpu"))
		if err != nil {
			return nil, err
		}
		return &kernelstore.Info{Manifest: kernelstore.Manifest{Kind: "cpu", Version: observed.Version, Release: 2, KernelSHA256: observed.SHA256}, KeyID: "publisher", Path: filepath.Join(dir, "vmlinuz-cpu")}, nil
	})
	if k[0].Label != "managed" || k[1].Error != "not found" || k[2].Label != "custom" {
		t.Fatalf("labels %q %q %q", k[0].Label, k[1].Label, k[2].Label)
	}
	// The name does not make a kernel newer or older.
	if app.VersionLess("6.18.60", "6.18.60-scuro-cpu") || app.VersionLess("6.18.60-scuro-cpu", "6.18.60") || !app.VersionLess("6.18.9-scuro-cpu", "6.18.60") {
		t.Fatal("the Scuro name changed how versions compare")
	}
	if a := kernelAdvice("6.18.62-scuro-cpu", []string{"6.18.62"}); a != "" {
		t.Fatalf("a current named kernel got advice %q", a)
	}
}

func TestKernelTrustFailureIsNotOptionalAbsence(t *testing.T) {
	got := app.ListManagedKernels("/store", "", func(string) (*kernelstore.Info, error) { return nil, errors.New("publisher revoked") })
	if got[0].Error == "not found" || got[1].Error == "not found" {
		t.Fatal("revoked key became missing optional GPU")
	}
	raw := app.InspectKernel("cpu", "/absent")
	if raw.Label == "managed" {
		t.Fatal("raw file gained publisher trust")
	}
}

func TestKernelStatusKeepsTechnicalDetailsOptional(t *testing.T) {
	kernels := []app.KernelInfo{{Kind: "cpu", Version: "6.18.63-scuro-cpu", Label: "managed", Release: 2, KeyID: "trusted-publisher", SHA256: strings.Repeat("a", 64), Path: "/retained/selected-kernel"}, {Kind: "gpu", Error: "not found"}}
	var out bytes.Buffer
	writeKernelStatus(&out, kernels, nil, time.Now())
	for _, want := range []string{"Trusted publisher", "Not installed (optional)", "RELEASE"} {
		if !strings.Contains(out.String(), want) {
			t.Fatal(out.String())
		}
	}
	if strings.Contains(out.String(), kernels[0].SHA256) || strings.Contains(out.String(), kernels[0].Path) {
		t.Fatal("routine status exposed technical detail", out.String())
	}
	out.Reset()
	writeKernelStatusView(&out, kernels, nil, time.Now(), true)
	for _, want := range []string{kernels[0].KeyID, kernels[0].SHA256, kernels[0].Path} {
		if !strings.Contains(out.String(), want) {
			t.Fatal(out.String())
		}
	}
}

func TestBundleInputRequiresAnExplicitRegularFileOrPipe(t *testing.T) {
	var out, errb bytes.Buffer
	null, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	if rc := kernelBundleCommand("install", []string{"-dry-run", "cpu"}, null, &out, &errb); rc != 2 || !strings.Contains(errb.String(), "Choose a signed kernel release bundle") {
		t.Fatalf("%d %s", rc, &errb)
	}
	out.Reset()
	errb.Reset()
	if rc := kernelBundleCommand("verify", []string{"cpu", t.TempDir()}, strings.NewReader(""), &out, &errb); rc != 1 || !strings.Contains(errb.String(), "regular file") {
		t.Fatalf("%d %s", rc, &errb)
	}
}

func TestKernelImpactIncludesSameVersionRebuildsAndUnknowns(t *testing.T) {
	dir := t.TempDir()
	fakeKernel(t, filepath.Join(dir, "same-family", "vmlinuz"), "6.18.63-scuro-cpu")
	observed, err := kernelstore.Inspect(filepath.Join(dir, "same-family", "vmlinuz"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "same-family", "manifest.json"), []byte(`{"kernel":"vmlinuz","kernel_sha256":"`+observed.SHA256+`"}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "unreadable-image"), 0755); err != nil {
		t.Fatal(err)
	}
	info := &kernelstore.Info{Manifest: kernelstore.Manifest{Kind: "cpu", KernelSHA256: strings.Repeat("b", 64)}}
	impact := kernelImpact(info, dir)
	if len(impact.Rebuild) != 1 || impact.Rebuild[0] != "same-family" || len(impact.Unknown) != 1 || impact.Unknown[0] != "unreadable-image" {
		t.Fatalf("%+v", impact)
	}
}

func TestPreviewCallsOutLowerLinuxVersionAndUnverifiedCurrentKernel(t *testing.T) {
	plan := &kernelstore.UpdatePlan{Action: "update", PreviousRelease: 1, PreviousVersion: "6.18.63-scuro-cpu", Kernel: &kernelstore.Info{Manifest: kernelstore.Manifest{Kind: "cpu", Version: "6.18.62-scuro-cpu", Release: 2}}}
	var out bytes.Buffer
	writeKernelPlan(&out, plan)
	if !strings.Contains(out.String(), "lower than the selected") || !strings.Contains(out.String(), "release notes") {
		t.Fatal(out.String())
	}
	plan.PreviousVersion = ""
	plan.PreviousError = "old publisher is revoked"
	out.Reset()
	writeKernelPlan(&out, plan)
	if !strings.Contains(out.String(), "selected kernel cannot be verified") {
		t.Fatal(out.String())
	}
}

func TestOptionalGPUAbsenceDoesNotRequestCPUInstallation(t *testing.T) {
	var out bytes.Buffer
	writeKernelStatus(&out, []app.KernelInfo{{Kind: "gpu", Error: "not found"}}, nil, time.Now())
	if strings.Contains(out.String(), "kernel install") {
		t.Fatal(out.String())
	}
	out.Reset()
	writeKernelStatus(&out, []app.KernelInfo{{Kind: "cpu", Error: "not found"}, {Kind: "gpu", Error: "bad signature"}}, nil, time.Now())
	for _, want := range []string{"Required kernel is missing", "Verification failed"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("lacks %q: %s", want, out.String())
		}
	}
}

func TestKernelSubcommandHelpUsesStdout(t *testing.T) {
	for _, command := range []string{"status", "check", "verify", "install", "pack", "build"} {
		var out, errb bytes.Buffer
		if rc := run([]string{"kernel", command, "-h"}, &out, &errb); rc != 0 || !strings.HasPrefix(out.String(), "Usage:") || errb.Len() != 0 {
			t.Fatalf("%s: %d %s %s", command, rc, &out, &errb)
		}
	}
}

// The kernel key is made once, scoped to kernels, and reused after that.
func TestEnsureKernelKeyMakesAScopedKeyOnce(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "scuro")
	priv, pub, made, err := ensureKernelKey(dir)
	if err != nil || !made {
		t.Fatalf("first use: made=%v err=%v", made, err)
	}
	k, err := imagesig.ParsePublic(pub)
	if err != nil || strings.Join(k.Scope, " ") != "cpu gpu" {
		t.Fatalf("public key %q: scope %v err %v", pub, k.Scope, err)
	}
	if info, err := os.Stat(filepath.Join(dir, kernelKeyFile)); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode: %v %v", info, err)
	}
	if err := os.Remove(filepath.Join(dir, kernelPubFile)); err != nil {
		t.Fatal(err)
	}
	priv2, pub2, made, err := ensureKernelKey(dir)
	if err != nil || made || !bytes.Equal(pub, pub2) || priv.Public().ID != priv2.Public().ID {
		t.Fatalf("second use: made=%v err=%v", made, err)
	}
	other, _, _ := imagesig.Generate()
	os.WriteFile(filepath.Join(dir, kernelPubFile), other, 0o644)
	if _, _, _, err := ensureKernelKey(dir); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("mismatched public key accepted: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, kernelKeyFile)); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := ensureKernelKey(dir); err == nil || !strings.Contains(err.Error(), "restore the private key") {
		t.Fatalf("missing private key: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, kernelKeyFile)); !os.IsNotExist(err) {
		t.Fatal("created a new private key beside an existing public key")
	}
}

func TestGPUKernelPreflightChecksTrustWithNoLocalKey(t *testing.T) {
	keys := t.TempDir()
	oldKernelKeysDir := app.KernelKeysDir
	app.KernelKeysDir = keys
	t.Cleanup(func() { app.KernelKeysDir = oldKernelKeysDir })

	local := t.TempDir()
	if err := checkGPUKernelKey(local); err != nil {
		t.Fatalf("first build without keys: %v", err)
	}
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(keys, u.Username+".pub")
	if err := os.WriteFile(dest, []byte("previous public key\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	err = checkGPUKernelKey(local)
	if err == nil || !strings.Contains(err.Error(), dest) {
		t.Fatalf("expected the conflicting host key path, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(local, kernelKeyFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("preflight created a signing key: %v", err)
	}
}

func TestPublishTrustedKeyKeepsExistingEntry(t *testing.T) {
	dir := t.TempDir()
	sudo := filepath.Join(dir, "sudo")
	if err := os.WriteFile(sudo, []byte("#!/bin/sh\nexec \"$@\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	dest := filepath.Join(dir, "keys", "publisher.pub")
	first := []byte("first public key\n")
	if err := publishTrustedKey(dest, first, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := publishTrustedKey(dest, []byte("different public key\n"), io.Discard, io.Discard); err == nil {
		t.Fatal("publication accepted a conflicting key")
	}
	got, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(got, first) {
		t.Fatalf("original key changed: %q, %v", got, err)
	}
}

// The build script records its output directory in out/latest-KIND. A record from an
// earlier build, a relative path, or a directory without a kernel is not accepted.
func TestBuiltKernelDirReadsTheRecord(t *testing.T) {
	work := t.TempDir()
	t.Setenv("SCURO_KERNEL_DIR", work)
	if err := os.MkdirAll(filepath.Join(work, "out"), 0o755); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(work, "out", "my build")
	if err := os.MkdirAll(filepath.Join(dir, "arch", "x86", "boot"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "arch", "x86", "boot", "bzImage"), []byte("k"), 0o644); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(work, "out", "latest-cpu")
	if _, err := builtKernelDir("cpu", time.Now()); err == nil {
		t.Fatal("no record accepted")
	}
	if err := os.WriteFile(record, []byte(dir+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, err := builtKernelDir("cpu", time.Now()); err != nil || got != dir {
		t.Fatalf("recorded dir: %q %v", got, err)
	}
	if _, err := builtKernelDir("cpu", time.Now().Add(time.Hour)); err == nil {
		t.Fatal("a record older than the build was accepted")
	}
	if err := os.WriteFile(record, []byte("out/relative\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := builtKernelDir("cpu", time.Now()); err == nil {
		t.Fatal("a relative record was accepted")
	}
	if err := os.WriteFile(record, []byte(filepath.Join(work, "empty")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := builtKernelDir("cpu", time.Now()); err == nil {
		t.Fatal("a directory without a kernel was accepted")
	}
}

// A build that was not selected, because its run stopped, is used again as long
// as a new build would be the same.
func TestFinishedKernelIsReusedWhileItIsCurrent(t *testing.T) {
	work := t.TempDir()
	t.Setenv("SCURO_KERNEL_DIR", work)
	store := kernelstore.New(filepath.Join(work, "store"), filepath.Join(work, "keys"))
	script := filepath.Join(work, "build-kernel.sh")
	answer := func(body string) {
		t.Helper()
		if err := os.WriteFile(script, []byte(body+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	answer("echo the newest")
	if out := finishedKernel(script, "gpu", store); out != "" {
		t.Fatalf("found %q without a build", out)
	}
	dir := filepath.Join(work, "out", "gpu-1", "build")
	fakeKernel(t, filepath.Join(dir, "arch", "x86", "boot", "bzImage"), "6.18.72-scuro-gpu")
	if err := os.WriteFile(filepath.Join(work, "out", "latest-gpu"), []byte(dir+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out := finishedKernel(script, "gpu", store); out != dir {
		t.Errorf("a finished build is not used again: %q", out)
	}
	for _, body := range []string{"echo Linux 2 replaces 1; exit 3", "echo no network >&2; exit 1"} {
		answer(body)
		if out := finishedKernel(script, "gpu", store); out != "" {
			t.Errorf("%s: used %q", body, out)
		}
	}
}

// A host that trusts no kernel publisher yet is told so, with the way to make one.
func TestKernelVerifyWithoutPublisherKeys(t *testing.T) {
	dir := t.TempDir()
	bundle := filepath.Join(dir, "empty.tar")
	if err := os.WriteFile(bundle, make([]byte, 1024), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	rc := kernelCmd([]string{"install", "-dry-run", "-store", filepath.Join(dir, "store"), "-keys", filepath.Join(dir, "keys"), "cpu", bundle}, &out, &errb)
	if rc != 1 || !strings.Contains(errb.String(), "No trusted kernel publishers on this host") || !strings.Contains(errb.String(), "scuro kernel build -install cpu") || strings.Contains(errb.String(), "lstat") {
		t.Fatalf("rc=%d\n%s", rc, &errb)
	}
}
