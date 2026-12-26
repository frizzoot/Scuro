package imagebuild

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/digest"
	"scuro/internal/kernelstore"
)

func TestManagedModulesRequireMatchingKernelAndCertificate(t *testing.T) {
	b := &Builder{Root: t.TempDir()}
	s := &Spec{NVIDIA: "595.99.02"}
	k := &kernelstore.Info{Manifest: kernelstore.Manifest{Kind: "gpu", KernelSHA256: strings.Repeat("a", 64), ModuleCertSHA256: strings.Repeat("b", 64)}}
	dir := filepath.Join(b.Root, "build", "nvidia", s.NVIDIA, k.KernelSHA256)
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"nvidia.ko", "nvidia-uvm.ko"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0644); err != nil {
			t.Fatal(err)
		}
	}
	module, _ := digest.FileHex(filepath.Join(dir, "nvidia.ko"))
	uvm, _ := digest.FileHex(filepath.Join(dir, "nvidia-uvm.ko"))
	receipt := map[string]string{"kernel_sha256": k.KernelSHA256, "certificate_sha256": k.ModuleCertSHA256, "nvidia": s.NVIDIA, "nvidia_sha256": module, "nvidia_uvm_sha256": uvm}
	write := func() {
		t.Helper()
		data, _ := json.Marshal(receipt)
		if err := os.WriteFile(filepath.Join(dir, "kernel.json"), data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	write()
	if err := b.checkManagedModules(s, k); err != nil {
		t.Fatal(err)
	}
	if got := NVIDIAVersions(b.Root); len(got) != 1 || got[0] != s.NVIDIA {
		t.Fatal(got)
	}
	for _, field := range []string{"kernel_sha256", "certificate_sha256", "nvidia", "nvidia_sha256", "nvidia_uvm_sha256"} {
		old := receipt[field]
		receipt[field] = "different"
		write()
		if err := b.checkManagedModules(s, k); err == nil {
			t.Fatalf("accepted mismatched %s", field)
		}
		receipt[field] = old
	}
	write()
	k.Kind = "cpu"
	if err := b.checkManagedModules(s, k); err == nil {
		t.Fatal("CPU kernel accepted for managed NVIDIA image")
	}
	k.Kind = "gpu"
	if err := os.WriteFile(filepath.Join(dir, "nvidia.ko"), []byte("changed"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := b.checkManagedModules(s, k); err == nil {
		t.Fatal("changed module accepted")
	}
}
