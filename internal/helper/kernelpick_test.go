package helper

import (
	"errors"
	"strings"
	"testing"

	"scuro/internal/policy"
	"scuro/internal/vaultbackup"
)

func TestPickKernel(t *testing.T) {
	s := &Server{}
	img := &Image{Kernel: "/img/vmlinuz", KernelSHA256: "own"}
	p := &policy.Policy{Name: "m"}
	if err := s.pickKernel(img, p, ""); err != nil || img.Kernel != "/img/vmlinuz" {
		t.Fatalf("no boot.kernel changed the kernel: %v %s", err, img.Kernel)
	}
	p.Boot.Kernel = policy.KernelGPU
	if err := s.pickKernel(img, p, ""); err == nil {
		t.Fatal("boot.kernel without a kernel store was accepted")
	}
	s.cfg.SignedKernel = func(kind string) (string, string, error) {
		if kind != "gpu" {
			return "", "", errors.New("not installed")
		}
		return "/store/gpu/vmlinuz", "gpusha", nil
	}
	if err := s.pickKernel(img, p, ""); err != nil || img.Kernel != "/store/gpu/vmlinuz" || img.KernelSHA256 != "gpusha" {
		t.Fatalf("got %v %s %s", err, img.Kernel, img.KernelSHA256)
	}
	p.Boot.Kernel = policy.KernelCPU
	if err := s.pickKernel(img, p, ""); err == nil || !strings.Contains(err.Error(), "scuro kernel ls") {
		t.Fatalf("missing kernel: %v", err)
	}
	if err := s.pickKernel(&Image{Disk: &DiskImage{}}, p, ""); err == nil {
		t.Fatal("imported disk accepted boot.kernel")
	}
}

func TestRecordedBootKeepsKernelAndDriverTogether(t *testing.T) {
	boot := &vaultbackup.Boot{Cmdline: upOldCmd + " scuro.kernel_sha256=old scuro.volumes=model:/model,nvidia-old:/driver"}
	sha, driver := boot.Parts()
	if sha != "old" || driver != "nvidia-old" {
		t.Fatalf("recorded boot resolved kernel %q, driver %q", sha, driver)
	}
	s := &Server{cfg: Config{
		TrustCallerOwnedFiles: true,
		SignedKernel: func(string) (string, string, error) {
			t.Fatal("a recorded boot used the new default")
			return "", "", nil
		},
		RetainedKernel: func(kind, digest string) (string, error) {
			if kind != policy.KernelGPU || digest != sha {
				t.Fatalf("retained kernel request: %q %q", kind, digest)
			}
			return "/store/old/vmlinuz", nil
		},
	}}
	p := &policy.Policy{Name: "gpu-machine"}
	p.Boot.Kernel = policy.KernelGPU
	img := &Image{}
	if err := s.pickKernel(img, p, sha); err != nil || img.KernelSHA256 != sha || img.Kernel != "/store/old/vmlinuz" {
		t.Fatalf("resolved kernel: %v %+v", err, img)
	}
}
