package app

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"scuro/internal/kernelstore"
)

func TestRetainedKernelBuildMatchesKernelAndCertificate(t *testing.T) {
	work := t.TempDir()
	makeBuild := func(generation, kernel, certificate string) string {
		t.Helper()
		g := filepath.Join(work, "out", generation)
		b := filepath.Join(g, "build")
		for _, dir := range []string{filepath.Join(g, "source"), filepath.Join(b, "arch", "x86", "boot"), filepath.Join(b, "certs"), filepath.Join(b, "scripts")} {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		for path, data := range map[string]string{"arch/x86/boot/bzImage": kernel, "certs/signing_key.x509": certificate, "certs/signing_key.pem": "key", "Module.symvers": "", "scripts/sign-file": ""} {
			if err := os.WriteFile(filepath.Join(b, path), []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return b
	}
	makeBuild("gpu-another-certificate", "selected kernel", "wrong cert")
	want := makeBuild("gpu-selected", "selected kernel", "selected cert")
	last := makeBuild("gpu-newer", "newer kernel", "newer cert")
	if err := os.WriteFile(filepath.Join(work, "out", "latest-gpu"), []byte(last+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hash := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
	info := &kernelstore.Info{Manifest: kernelstore.Manifest{Kind: "gpu", KernelSHA256: hash("selected kernel"), ModuleCertSHA256: hash("selected cert")}}
	if got, err := RetainedKernelBuild(work, info); err != nil || got != want {
		t.Fatalf("selected %q instead of %q: %v", got, want, err)
	}
	// The CPU kernel has no modules, so its hash is enough.
	cpu := makeBuild("cpu-selected", "cpu kernel", "")
	if got, err := RetainedKernelBuild(work, &kernelstore.Info{Manifest: kernelstore.Manifest{Kind: "cpu", KernelSHA256: hash("cpu kernel")}}); err != nil || got != cpu {
		t.Fatalf("CPU kernel: %q %v", got, err)
	}
	info.ModuleCertSHA256 = hash("missing cert")
	if _, err := RetainedKernelBuild(work, info); err == nil {
		t.Fatal("kernel without the correct certificate was accepted")
	}
}

func TestKernelIsCurrent(t *testing.T) {
	script := filepath.Join(t.TempDir(), "build-kernel.sh")
	for _, c := range []struct {
		body    string
		current bool
		reason  string
		err     string
	}{
		{"echo \"$* is the newest\"", true, "gpu --current /build is the newest", ""},
		{"echo Linux 2 replaces 1; exit 3", false, "Linux 2 replaces 1", ""},
		{"echo curl failed >&2; echo Error: No releases >&2; exit 1", false, "", "No releases"},
	} {
		if err := os.WriteFile(script, []byte(c.body+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		current, reason, err := KernelIsCurrent(script, "gpu", "/build", false)
		if current != c.current || reason != c.reason || (err == nil) != (c.err == "") || err != nil && err.Error() != c.err {
			t.Errorf("%q: %v %q %v", c.body, current, reason, err)
		}
	}
	if err := os.WriteFile(script, []byte("echo \"$*\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, reason, err := KernelIsCurrent(script, "cpu", "/build", true); err != nil || reason != "cpu --current /build --offline" {
		t.Errorf("offline: %q %v", reason, err)
	}
	if v, err := NewestKernel(script, "cpu"); err != nil || v != "cpu --newest" {
		t.Errorf("newest: %q %v", v, err)
	}
	if _, _, err := KernelIsCurrent("", "gpu", "/build", false); err == nil {
		t.Error("no script was accepted")
	}
}
