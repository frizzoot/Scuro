package helper

import (
	"errors"
	"fmt"

	"scuro/internal/policy"
)

// DriverMount is where the guest finds a policy's GPU driver volume.
const DriverMount = "/driver"

// pickKernel swaps an image's own kernel for the host's selected signed
// kernel when the policy names a kind (boot.kernel), so one image runs on
// the CPU or the GPU kernel. The kernel's hash then stands in for the
// image's everywhere it is used: the boot command line, the measured boot
// and a vault's recorded boot.
func (s *Server) pickKernel(img *Image, p *policy.Policy, recordedSHA string) error {
	kind := p.Boot.Kernel
	if kind == "" {
		return nil
	}
	if img.Disk != nil {
		return errors.New("helper: boot.kernel does not apply to imported disk images")
	}
	if recordedSHA != "" {
		if s.cfg.RetainedKernel == nil {
			return errors.New("helper: boot.kernel needs the retained kernel store")
		}
		path, err := s.cfg.RetainedKernel(kind, recordedSHA)
		if err != nil {
			return fmt.Errorf("helper: the recorded %s kernel for %s is unavailable: %w (see scuro kernel ls)", kind, p.Name, err)
		}
		img.Kernel, img.KernelSHA256 = path, recordedSHA
		return nil
	}
	if s.cfg.SignedKernel == nil {
		return errors.New("helper: boot.kernel needs the kernel store, which this helper has none of")
	}
	path, sum, err := s.cfg.SignedKernel(kind)
	if err != nil {
		return fmt.Errorf("helper: the policy of %s asks for the signed %s kernel: %w (see scuro kernel ls)", p.Name, kind, err)
	}
	img.Kernel, img.KernelSHA256 = path, sum
	return nil
}
