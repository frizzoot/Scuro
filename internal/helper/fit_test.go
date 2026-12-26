package helper

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/fit"
	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
)

func TestStartRefusesAVMThatClearlyDoesNotFit(t *testing.T) {
	s := testServer(t)
	host := fit.Host{MemAvailKiB: 100 << 10} // 100 MiB free; the policy wants 64 MiB plus QEMU's overhead
	s.cfg.Fit = func() fit.Host { return host }
	resp := s.Do(helperipc.Request{Op: helperipc.OpStart, Policy: cpuPolicy, Image: "base"})
	if !strings.Contains(resp.Error, "not enough room on this host") || !strings.Contains(resp.Error, "VM demo needs about") {
		t.Fatalf("error = %q", resp.Error)
	}
	// With room, the start goes on and fails later for the missing image.
	host.MemAvailKiB = 4 << 20
	resp = s.Do(helperipc.Request{Op: helperipc.OpStart, Policy: cpuPolicy, Image: "base"})
	if strings.Contains(resp.Error, "not enough room") {
		t.Fatalf("a VM that fits was refused: %q", resp.Error)
	}
}

func TestStartPlanMeasuresVaultGrowthOnItsFilesystem(t *testing.T) {
	s := testServer(t)
	writeImage(t, s.cfg.ImagesDir, goodManifest)
	s.cfg.ImageKeysDir, s.cfg.VaultDir = t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(s.cfg.ImageKeysDir, "test.pub"), imagesig.MarshalPublic(testKey.pub), 0o644); err != nil {
		t.Fatal(err)
	}
	vaultDir := s.vaultDir("demo")
	if err := os.Mkdir(vaultDir, 0o711); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(vaultMeta{Version: 1, Owner: 1000, MiB: 16})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vaultDir, "vault.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	vaultDisk := filepath.Join(vaultDir, "vault.raw")
	if err := os.WriteFile(vaultDisk, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(vaultDisk, 16<<20); err != nil {
		t.Fatal(err)
	}
	s.cfg.Fit = func() fit.Host {
		return fit.Host{MemAvailKiB: 1 << 20, Space: func(path string) (fit.Space, bool) {
			if path == vaultDisk {
				return fit.Space{Free: 90 << 20, ID: 2}, true // growth plus reserve do not fit
			}
			return fit.Space{Free: 1 << 30, ID: 1}, true
		}}
	}
	doc := strings.Replace(cpuPolicy, `"memory_mib":64`, `"memory_mib":64,"scratch_mib":64,"vault_mib":48,"vault_seal":"off_insecure"`, 1)
	req := helperipc.Request{Op: helperipc.OpStartPlan, Policy: doc, Image: "base", Owner: 1000}
	resp := s.Do(req)
	p := resp.StartPlan
	if resp.Error != "" || p == nil || p.ExistingVaultMiB != 16 || p.VaultMiB != 48 || p.KernelSHA256 != kernelHash {
		t.Fatalf("plan: %+v", resp)
	}
	fs := p.Capacity.Filesystems
	if len(fs) != 2 || fs[0].RequiredBytes != 64<<20 || fs[1].RequiredBytes != 32<<20 || !fs[1].Measured || fs[1].Disks[0].Dir != vaultDisk {
		t.Fatalf("filesystems: %+v", fs)
	}
	if len(p.Capacity.Problems) != 1 || !strings.Contains(p.Capacity.Problems[0], vaultDisk) {
		t.Fatalf("shortfall: %v", p.Capacity.Problems)
	}
	req.Op = helperipc.OpStart
	if r := s.Do(req); !strings.Contains(r.Error, p.Capacity.Problems[0]) {
		t.Fatalf("start did not catch the previewed shortfall: %+v", r)
	}
	st, err := os.Stat(vaultDisk)
	if err != nil || st.Size() != 16<<20 || len(s.vms) != 0 {
		t.Fatalf("plan changed VM state, vault: %v, error: %v", st, err)
	}
	s.cfg.MinReleaseDir = t.TempDir()
	if err := RaiseMinRelease(s.cfg.MinReleaseDir, "base", p.Release+1, false); err != nil {
		t.Fatal(err)
	}
	req.Op = helperipc.OpStartPlan
	if r := s.Do(req); r.StartPlan != nil || !strings.Contains(r.Error, "older than release") {
		t.Fatalf("preview ignored release floor: %+v", r)
	}
	req.Op, req.Owner = helperipc.OpStartPlan, 1001
	if r := s.Do(req); r.StartPlan != nil || !strings.Contains(r.Error, "belongs to another user") {
		t.Fatalf("another user's vault was visible: %+v", r)
	}
}
