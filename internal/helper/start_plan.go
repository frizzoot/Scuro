package helper

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"scuro/internal/fit"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/vm"
)

// startPlan reads the selected boot inputs without pinning the image or
// creating guest state. Start checks the inputs again when it uses them.
func (s *Server) startPlan(req helperipc.Request) (helperipc.StartPlan, error) {
	var plan helperipc.StartPlan
	p, err := policy.Parse([]byte(req.Policy))
	if err != nil {
		return plan, err
	}
	if err := vm.Supported(p, false); err != nil {
		return plan, fmt.Errorf("helper: %w", err)
	}
	if err := s.resolveGPU(p); err != nil {
		return plan, err
	}
	need, existingVault, err := s.startNeed(p, req.Owner)
	if err != nil {
		return plan, err
	}
	if req.RequireNewVault && existingVault != 0 {
		return plan, fmt.Errorf("helper: a vault of an earlier VM already uses the name %s. Add -reuse-vault to attach it", p.Name)
	}
	keys, err := LoadTrustedKeys(s.cfg.ImageKeysDir, s.cfg.requireRoot())
	if err != nil {
		return plan, err
	}
	boot, err := s.vaultBootForStart(p, req.Image, req.Owner, false)
	if err != nil {
		return plan, err
	}
	var img *Image
	if boot != nil {
		img, err = s.loadVaultBootImage(req.Image, boot.ManifestDigest, keys)
	} else {
		img, err = s.loadImage(req.Image, keys)
	}
	if err != nil {
		return plan, err
	}
	if err := CheckNeeds(req.Image, img.Needs, p); err != nil {
		return plan, err
	}
	if img.Disk != nil {
		if err := vm.Supported(p, true); err != nil {
			return plan, fmt.Errorf("helper: %w", err)
		}
	}
	if req.Reattach == helperipc.ReattachDisk && img.Disk == nil {
		return plan, fmt.Errorf("helper: %s is not an imported disk image, so it cannot use the kept disk of %s", req.Image, p.Name)
	}
	s.mu.Lock()
	err = s.checkReattach(p, req.Owner, req.Reattach)
	var over []string
	if err == nil {
		over, err = s.limitProblems(p)
	}
	s.mu.Unlock()
	if err != nil {
		return plan, err
	}
	kernel, driver := boot.Parts()
	if err := s.pickKernel(img, p, kernel); err != nil {
		return plan, err
	}
	if _, err := s.checkBootRelease(p, req.Image, img, boot != nil, false); err != nil {
		return plan, err
	}
	plan = helperipc.StartPlan{
		Name: p.Name, Image: req.Image, Release: img.Release,
		Kernel: s.kernelVersion(img.Kernel), KernelSHA256: img.KernelSHA256, Programs: img.Programs,
		VaultMiB: p.Resources.VaultMiB, ExistingVaultMiB: existingVault,
	}
	if img.Disk != nil {
		if err := checkDiskPolicy(p, img.Disk); err != nil {
			return plan, err
		}
		plan.ImportedDiskSize = uint64(img.Disk.Size)
	}
	if p.GPU.Driver != "" {
		volume, err := s.startDriver(p, img, driver, keys)
		if err != nil {
			return plan, err
		}
		plan.DriverVolume = volume.Name
	}
	sample := s.cfg.Fit
	if sample == nil {
		sample = fit.Current
	}
	plan.Capacity = sample().Assess(need)
	plan.Capacity.Problems = append(plan.Capacity.Problems, over...)
	return plan, nil
}

// startNeed counts only new allocations. Vault growth uses the existing disk
// path so a vault on a mounted filesystem is measured on that filesystem.
func (s *Server) startNeed(p *policy.Policy, owner int) (fit.Need, int, error) {
	if err := s.checkVaultOnline(p.Name); err != nil {
		return fit.Need{}, 0, err
	}
	need := fit.Need{Who: "VM " + p.Name, MemMiB: uint64(p.Resources.MemoryMiB)}
	if p.Resources.ScratchMiB > 0 {
		need.Disks = append(need.Disks, fit.Disk{Dir: filepath.Join(s.cfg.StateDir, p.Name), Bytes: uint64(p.Resources.ScratchMiB) << 20, What: "its scratch disk"})
	}
	if p.Resources.VaultMiB == 0 {
		return need, 0, nil
	}
	existing := 0
	path, purpose := s.cfg.VaultDir, "its new vault"
	dir, err := s.resolveVault(p.Name)
	if err != nil {
		return need, 0, err
	}
	meta, err := readVaultMeta(dir)
	switch {
	case err == nil:
		path = filepath.Join(dir, "vault.raw")
		if err := checkVaultPolicy(p, owner, meta, path); err != nil {
			return need, 0, err
		}
		existing, purpose = meta.MiB, "vault growth"
	case !errors.Is(err, os.ErrNotExist):
		return need, 0, fmt.Errorf("helper: vault %s: %w", p.Name, err)
	}
	if growth := p.Resources.VaultMiB - existing; growth > 0 {
		need.Disks = append(need.Disks, fit.Disk{Dir: path, Bytes: uint64(growth) << 20, What: purpose})
	}
	return need, existing, nil
}

func (s *Server) checkFit(p *policy.Policy, owner int) error {
	if s.cfg.Fit == nil {
		return nil
	}
	need, _, err := s.startNeed(p, owner)
	if err != nil {
		return err
	}
	if problems := s.cfg.Fit().Check(need); len(problems) > 0 {
		return fmt.Errorf("helper: not enough room on this host: %s. Stop another VM or lower the policy's resources", strings.Join(problems, ". "))
	}
	return nil
}
