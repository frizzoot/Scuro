package imagebuild

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"scuro/internal/digest"
	"scuro/internal/kernelstore"
)

// checkManagedModules refuses to pair a newly selected signed GPU kernel with
// an old shared module cache. The receipt is build evidence, not remote attestation.
func (b *Builder) checkManagedModules(s *Spec, kernel *kernelstore.Info) error {
	if kernel.Kind != "gpu" {
		return errors.New("NVIDIA images require the managed gpu kernel or an explicit compatible custom kernel")
	}
	dir := filepath.Join(b.Root, "build", "nvidia", s.NVIDIA, kernel.KernelSHA256)
	file, err := os.OpenFile(filepath.Join(dir, "kernel.json"), os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("no signed NVIDIA %s module build for kernel %s. Build modules against this kernel's retained source/output before building the image", s.NVIDIA, kernel.KernelSHA256)
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return errors.New("invalid module build receipt")
	}
	data, err := io.ReadAll(io.LimitReader(file, 16385))
	if err != nil {
		return err
	}
	if len(data) > 16384 {
		return errors.New("module build receipt too large")
	}
	var receipt struct {
		Kernel      string `json:"kernel_sha256"`
		Certificate string `json:"certificate_sha256"`
		NVIDIA      string `json:"nvidia"`
		Module      string `json:"nvidia_sha256"`
		UVM         string `json:"nvidia_uvm_sha256"`
	}
	if err := json.Unmarshal(data, &receipt); err != nil {
		return err
	}
	if receipt.Kernel != kernel.KernelSHA256 || receipt.Certificate != kernel.ModuleCertSHA256 || receipt.NVIDIA != s.NVIDIA {
		return errors.New("NVIDIA module build does not match the selected signed kernel and certificate")
	}
	for name, want := range map[string]string{"nvidia.ko": receipt.Module, "nvidia-uvm.ko": receipt.UVM} {
		got, err := digest.FileHex(filepath.Join(dir, name))
		if err != nil || got != want {
			return fmt.Errorf("NVIDIA module %s differs from its build receipt", name)
		}
	}
	return nil
}
