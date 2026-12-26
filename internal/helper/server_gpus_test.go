package helper

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"scuro/internal/gpu"
	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
)

func TestCardState(t *testing.T) {
	for _, c := range []struct {
		name, driver, holder string
		running, dirty       bool
		want                 string
	}{
		{"free", "vfio-pci", "", false, false, helperipc.CardFree},
		{"dirty", "vfio-pci", "", false, true, helperipc.CardDirty},
		{"held", "vfio-pci", "llm", true, true, helperipc.CardHeld},
		{"quarantined after failed reset", "vfio-pci", "llm", false, true, helperipc.CardQuarantined},
		{"host driver", "nvidia", "", false, false, helperipc.CardHost},
		{"unbound", "", "", false, false, helperipc.CardUnbound},
	} {
		if got := cardState(c.driver, c.holder, true, c.running, c.dirty); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
	for _, driver := range []string{"amdgpu", "vfio-pci", ""} {
		if got := cardState(driver, "", false, false, false); got != helperipc.CardUnsupported {
			t.Errorf("a card that VMs cannot use, driver %q: got %q", driver, got)
		}
	}
}

// needsGPUs skips a test where the helper refuses every GPU policy.
func needsGPUs(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("VMs of this architecture have no GPU")
	}
}

func TestGPUStartCleanRefusalReleasesGuard(t *testing.T) {
	needsGPUs(t)
	s := testServer(t)
	writeImage(t, s.cfg.ImagesDir, goodManifest)
	s.cfg.ImageKeysDir, s.cfg.NoTPM = t.TempDir(), true
	if err := os.WriteFile(filepath.Join(s.cfg.ImageKeysDir, "test.pub"), imagesig.MarshalPublic(testKey.pub), 0o644); err != nil {
		t.Fatal(err)
	}
	s.uidGuardDir = filepath.Join(t.TempDir(), "guards")
	if err := s.loadUIDGuards(); err != nil {
		t.Fatal(err)
	}
	sys := t.TempDir()
	s.cfg.Sysfs = gpu.Sysfs(sys)
	const addr = "0000:01:00.0"
	dev := filepath.Join(sys, "bus/pci/devices", addr)
	group := filepath.Join(sys, "kernel/iommu_groups/1/devices")
	for _, dir := range []string{dev, group, filepath.Join(sys, "class/iommu/dmar0/intel-iommu")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for file, value := range map[string]string{
		filepath.Join(dev, "vendor"):                             "0x10de",
		filepath.Join(dev, "device"):                             "0x2484",
		filepath.Join(dev, "class"):                              "0x030000",
		filepath.Join(dev, "driver_override"):                    "(null)",
		filepath.Join(sys, "class/iommu/dmar0/intel-iommu/ecap"): "f050da",
	} {
		if err := os.WriteFile(file, []byte(value), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		filepath.Join(dev, "driver"):      "/sys/bus/pci/drivers/nvidia",
		filepath.Join(dev, "iommu_group"): filepath.Dir(group),
		filepath.Join(group, addr):        dev,
	} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	doc := strings.Replace(cpuPolicy, `"gpu":{"mode":"none"}`, `"gpu":{"mode":"vfio","devices":["`+addr+`"]}`, 1)
	doc = strings.Replace(doc, `"memory_mib":64`, `"memory_mib":512`, 1)
	_, err := s.start(helperipc.Request{Op: helperipc.OpStart, Policy: doc, Image: "base", Owner: 1000})
	var bindErr *gpu.BindError
	if !errors.As(err, &bindErr) || bindErr.MayHaveChanged {
		t.Fatalf("expected a clean bind refusal, got %v", err)
	}
	guards, err := os.ReadDir(s.uidGuardDir)
	if err != nil || len(guards) != 0 || s.gpus[addr] != "" || s.slots[0] {
		t.Fatalf("clean refusal retained ownership: guards=%v err=%v gpu=%q slot=%t", guards, err, s.gpus[addr], s.slots[0])
	}

	// With the driver removed, the bind writes driver_override, then fails
	// at drivers_probe. That partial write must retain the guard.
	if err := os.Remove(filepath.Join(dev, "driver")); err != nil {
		t.Fatal(err)
	}
	_, err = s.start(helperipc.Request{Op: helperipc.OpStart, Policy: doc, Image: "base", Owner: 1000})
	if !errors.As(err, &bindErr) || !bindErr.MayHaveChanged {
		t.Fatalf("expected an incomplete bind, got %v", err)
	}
	if s.holds[addr] != "partial_bind" {
		t.Fatal("missing partial bind diagnostic")
	}
	guards, err = os.ReadDir(s.uidGuardDir)
	if err != nil || len(guards) != 1 || s.gpus[addr] != "demo" || !s.slots[0] {
		t.Fatalf("incomplete bind lost its hold: guards=%v err=%v gpu=%q slot=%t", guards, err, s.gpus[addr], s.slots[0])
	}
}

// A card that VMs cannot use is refused whether the policy names the card or
// its functions, and also when the policy turns the memory wipe off.
func TestStartRefusesAnUnsupportedCard(t *testing.T) {
	needsGPUs(t)
	s := testServer(t)
	sys := t.TempDir()
	s.cfg.Sysfs = gpu.Sysfs(sys)
	const addr = "0000:03:00.0"
	dev := filepath.Join(sys, "bus/pci/devices", addr)
	group := filepath.Join(sys, "kernel/iommu_groups/1/devices")
	for _, dir := range []string{dev, group} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, v := range map[string]string{"vendor": "0x1002", "device": "0x73bf", "class": "0x030000"} {
		if err := os.WriteFile(filepath.Join(dev, name), []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Dir(group), filepath.Join(dev, "iommu_group")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dev, filepath.Join(group, addr)); err != nil {
		t.Fatal(err)
	}
	for _, g := range []string{
		`{"mode":"vfio","card":"auto"}`,
		`{"mode":"vfio","card":"` + addr + `"}`,
		`{"mode":"vfio","devices":["` + addr + `"]}`,
		`{"mode":"vfio","devices":["` + addr + `"],"vram_wipe":"off_insecure"}`,
	} {
		doc := strings.Replace(cpuPolicy, `"gpu":{"mode":"none"}`, `"gpu":`+g, 1)
		doc = strings.Replace(doc, `"memory_mib":64`, `"memory_mib":512`, 1)
		_, err := s.start(helperipc.Request{Op: helperipc.OpStart, Policy: doc, Image: "base", Owner: 1000})
		if err == nil || !strings.Contains(err.Error(), gpu.Needs) {
			t.Errorf("%s: %v", g, err)
		}
	}
	if cards := s.cards(); len(cards) != 1 || cards[0].State != helperipc.CardUnsupported || len(cards[0].Problems) != 0 {
		t.Errorf("listed as %+v", cards)
	}
}
