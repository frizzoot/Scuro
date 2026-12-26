package gpu

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeSys builds a sysfs tree shaped like a desktop board with one RTX 3070:
// group 1 = root port 00:01.0 + GPU 01:00.0 + HDMI audio 01:00.1.
func fakeSys(t *testing.T) Sysfs {
	t.Helper()
	root := t.TempDir()
	s := Sysfs(root)
	mk := func(p, v string) {
		full := filepath.Join(root, p)
		os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, p string) {
		full := filepath.Join(root, p)
		os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.Symlink(target, full); err != nil {
			t.Fatal(err)
		}
	}
	dev := func(addr, vendor, device, class, driver string, group string) {
		base := "bus/pci/devices/" + addr + "/"
		mk(base+"vendor", vendor)
		mk(base+"device", device)
		mk(base+"class", class)
		mk(base+"driver_override", "(null)")
		mk(base+"reset", "")
		if driver != "" {
			os.MkdirAll(filepath.Join(root, "bus/pci/drivers", driver), 0o755)
			link("../../../bus/pci/drivers/"+driver, base+"driver")
		}
		link("../../../kernel/iommu_groups/"+group, base+"iommu_group")
		link("../../../../bus/pci/devices/"+addr, "kernel/iommu_groups/"+group+"/devices/"+addr)
	}
	dev("0000:00:01.0", "0x8086", "0x1901", "0x060400", "pcieport", "1")
	dev("0000:01:00.0", "0x10de", "0x2484", "0x030000", "nvidia", "1")
	dev("0000:01:00.1", "0x10de", "0x228b", "0x040300", "snd_hda_intel", "1")
	dev("0000:00:17.0", "0x8086", "0x06d2", "0x010601", "ahci", "2")
	mk("class/iommu/dmar0/intel-iommu/ecap", "f050da")
	mk("module/vfio_iommu_type1/parameters/allow_unsafe_interrupts", "N")
	for _, d := range []string{"nvidia", "snd_hda_intel", "vfio-pci", "ahci", "pcieport"} {
		mk("bus/pci/drivers/"+d+"/unbind", "")
	}
	mk("bus/pci/drivers_probe", "")
	return s
}

func TestPreflightCleanGroup(t *testing.T) {
	s := fakeSys(t)
	r := s.Preflight([]string{"0000:01:00.0", "0000:01:00.1"})
	if !r.OK() {
		t.Fatalf("problems: %v", r.Problems)
	}
	if len(r.Bridges) != 1 || r.Bridges[0].Addr != "0000:00:01.0" {
		t.Errorf("bridges: %+v", r.Bridges)
	}
}

func TestPreflightIncompleteGroup(t *testing.T) {
	s := fakeSys(t)
	r := s.Preflight([]string{"0000:01:00.0"})
	if r.OK() || !strings.Contains(strings.Join(r.Problems, "\n"), "0000:01:00.1") {
		t.Fatalf("missing audio function not reported: %v", r.Problems)
	}
}

func TestPreflightRejects(t *testing.T) {
	cases := map[string]func(s Sysfs){
		"no interrupt remapping": func(s Sysfs) {
			os.WriteFile(s.path("class/iommu/dmar0/intel-iommu/ecap"), []byte("f050d0\n"), 0o644)
		},
		"unsafe interrupts": func(s Sysfs) {
			os.WriteFile(s.path("module/vfio_iommu_type1/parameters/allow_unsafe_interrupts"), []byte("Y\n"), 0o644)
		},
		"no iommu": func(s Sysfs) { os.RemoveAll(s.path("kernel/iommu_groups")); os.RemoveAll(s.path("class/iommu")) },
	}
	for name, mutate := range cases {
		s := fakeSys(t)
		mutate(s)
		if r := s.Preflight([]string{"0000:01:00.0", "0000:01:00.1"}); r.OK() {
			t.Errorf("%s: preflight passed", name)
		}
	}
	s := fakeSys(t)
	if r := s.Preflight([]string{"0000:00:01.0"}); r.OK() {
		t.Error("bridge passthrough allowed")
	}
	if r := s.Preflight([]string{"0000:09:00.0"}); r.OK() {
		t.Error("missing device allowed")
	}
}

func TestBindWritesSysfs(t *testing.T) {
	s := fakeSys(t)
	// Simulate the kernel: after drivers_probe, the device lands on vfio-pci.
	addr := "0000:01:00.0"
	drv := s.dev(addr, "driver")
	os.Remove(drv)
	os.Symlink("../../../bus/pci/drivers/vfio-pci", drv)
	orig, err := s.Bind([]string{addr})
	if err != nil {
		t.Fatal(err)
	}
	if orig[addr] != "vfio-pci" {
		t.Errorf("orig %v", orig)
	}
	// Now a device that needs moving: the fake kernel never rebinds it,
	// so Bind must report failure rather than claim success.
	_, err = s.Bind([]string{"0000:01:00.1"})
	var bindErr *BindError
	if !errors.As(err, &bindErr) || !bindErr.MayHaveChanged {
		t.Fatalf("bind failed after writing sysfs without marking device state uncertain: %v", err)
	}
	got, _ := os.ReadFile(s.dev("0000:01:00.1", "driver_override"))
	if string(got) != "vfio-pci" {
		t.Errorf("driver_override = %q", got)
	}
	got, _ = os.ReadFile(s.path("bus/pci/drivers/snd_hda_intel/unbind"))
	if string(got) != "0000:01:00.1" {
		t.Errorf("unbind = %q", got)
	}
}

func TestBindRefusesLiveDisplayDriver(t *testing.T) {
	s := fakeSys(t) // 01:00.0 is on "nvidia"
	_, err := s.Bind([]string{"0000:01:00.1", "0000:01:00.0"})
	var bindErr *BindError
	if !errors.As(err, &bindErr) || bindErr.MayHaveChanged || !strings.Contains(err.Error(), "scuro gpu take 0000:01:00.0") {
		t.Fatalf("got %v", err)
	}
	got, _ := os.ReadFile(s.path("bus/pci/drivers/nvidia/unbind"))
	if string(got) != "\n" { // fakeSys seeds every attribute with "\n"
		t.Fatalf("wrote to nvidia unbind: %q", got)
	}
	got, _ = os.ReadFile(s.dev("0000:01:00.1", "driver_override"))
	if string(got) != "(null)\n" {
		t.Fatalf("wrote to the audio function before refusing its display group: %q", got)
	}
}

func TestReleaseSharedSlotReset(t *testing.T) {
	s := fakeSys(t)
	gpu, audio := "0000:01:00.0", "0000:01:00.1"
	// Like the real card: the audio function has no reset of its own.
	os.Remove(s.dev(audio, "reset"))
	if err := s.Release([]string{gpu, audio}); err != nil {
		t.Fatalf("release: %v", err)
	}
	got, _ := os.ReadFile(s.dev(gpu, "reset"))
	if string(got) != "1" {
		t.Errorf("gpu reset = %q", got)
	}
	// No function in the slot can reset: release must fail.
	os.Remove(s.dev(gpu, "reset"))
	if err := s.Release([]string{gpu, audio}); err == nil {
		t.Fatal("release succeeded with no reset available")
	}
}

// onVFIO moves both functions of the fake card to vfio-pci, as after a VM.
func onVFIO(t *testing.T, s Sysfs, addrs ...string) {
	t.Helper()
	for _, a := range addrs {
		os.Remove(s.dev(a, "driver"))
		if err := os.Symlink("../../../bus/pci/drivers/vfio-pci", s.dev(a, "driver")); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(s.dev(a, "driver_override"), []byte("vfio-pci"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReleaseResetsEveryFunctionThatCan(t *testing.T) {
	s := fakeSys(t)
	gpu, audio := "0000:01:00.0", "0000:01:00.1"
	onVFIO(t, s, gpu, audio)
	if err := s.Release([]string{audio, gpu}); err != nil {
		t.Fatalf("release: %v", err)
	}
	for _, a := range []string{gpu, audio} {
		if got, _ := os.ReadFile(s.dev(a, "reset")); string(got) != "1" {
			t.Errorf("%s reset = %q", a, got)
		}
	}
	// A reset of the audio function alone does not cover the GPU.
	os.Remove(s.dev(gpu, "reset"))
	if err := s.Release([]string{audio, gpu}); err == nil {
		t.Error("release succeeded although the GPU did not reset")
	}
}

func TestReleaseNeedsToKnowThatAFunctionHasNoReset(t *testing.T) {
	s := fakeSys(t)
	gpu, audio := "0000:01:00.0", "0000:01:00.1"
	onVFIO(t, s, gpu, audio)
	reset := s.dev(audio, "reset")
	os.Remove(reset)
	if err := os.Symlink("reset", reset); err != nil { // cannot be read, but is there
		t.Fatal(err)
	}
	if err := s.Release([]string{gpu, audio}); err == nil {
		t.Error("release succeeded although the reset of a function could not be read")
	}
}

func TestReleaseKeepsAnUnresetCardFromHostDrivers(t *testing.T) {
	s := fakeSys(t)
	gpu, audio := "0000:01:00.0", "0000:01:00.1"
	onVFIO(t, s, gpu, audio)
	os.Remove(s.dev(gpu, "reset"))
	unbind, probe := s.path("bus/pci/drivers/vfio-pci/unbind"), s.path("bus/pci/drivers_probe")
	os.WriteFile(unbind, nil, 0o644)
	os.WriteFile(probe, nil, 0o644)
	if err := s.Release([]string{gpu, audio}); err == nil {
		t.Fatal("release succeeded without a reset")
	}
	for _, p := range []string{unbind, probe} {
		if got, _ := os.ReadFile(p); len(got) != 0 {
			t.Errorf("%s = %q", filepath.Base(p), got)
		}
	}
	for _, a := range []string{gpu, audio} {
		if got, _ := os.ReadFile(s.dev(a, "driver_override")); string(got) != "vfio-pci" {
			t.Errorf("%s driver_override = %q", a, got)
		}
	}
}

func TestDisplayListsCards(t *testing.T) {
	s := fakeSys(t)
	cards, err := s.Display()
	if err != nil {
		t.Fatal(err)
	}
	if len(cards) != 1 || cards[0].Addr != "0000:01:00.0" || cards[0].Driver != "nvidia" || cards[0].Group != 1 {
		t.Fatalf("got %+v", cards)
	}
}

func TestConnectedListsOnlyOutputsWithAMonitor(t *testing.T) {
	s := fakeSys(t)
	base := filepath.Join(string(s), "bus/pci/devices/0000:01:00.0/drm/card1")
	for name, status := range map[string]string{"card1-DP-1": "connected", "card1-HDMI-A-1": "disconnected", "card1-DP-2": "connected"} {
		os.MkdirAll(filepath.Join(base, name), 0o755)
		os.WriteFile(filepath.Join(base, name, "status"), []byte(status+"\n"), 0o644)
	}
	os.MkdirAll(filepath.Join(base, "power"), 0o755)
	if got := strings.Join(s.Connected("0000:01:00.0"), ","); got != "DP-1,DP-2" {
		t.Fatalf("Connected = %q, want DP-1,DP-2", got)
	}
	if got := s.Connected("0000:01:00.1"); len(got) != 0 {
		t.Fatalf("a card with no DRM outputs reported %v", got)
	}
}

func TestReleaseKeepingLeavesAHandedOverCardOnVFIO(t *testing.T) {
	s := fakeSys(t)
	gpu, audio := "0000:01:00.0", "0000:01:00.1"
	probe := filepath.Join(string(s), "bus/pci/drivers_probe")
	os.WriteFile(probe, nil, 0o644)
	if err := s.ReleaseKeeping([]string{gpu, audio}, []string{gpu}); err != nil {
		t.Fatalf("release: %v", err)
	}
	// Both were reset, but only the audio function was given back to the host.
	if got, _ := os.ReadFile(s.dev(gpu, "reset")); string(got) != "1" {
		t.Errorf("gpu reset = %q", got)
	}
	if got, _ := os.ReadFile(s.dev(gpu, "driver_override")); strings.TrimSpace(string(got)) == "" {
		t.Errorf("a handed-over card lost its vfio-pci override")
	}
	if got, _ := os.ReadFile(s.dev(audio, "driver_override")); strings.TrimSpace(string(got)) != "" {
		t.Errorf("the audio function kept its override: %q", got)
	}
	if got, _ := os.ReadFile(probe); strings.Contains(string(got), gpu) {
		t.Errorf("a handed-over card was probed by host drivers")
	}
}

func TestInterruptRemappingOnAMDAndUnknownUnits(t *testing.T) {
	mk := func(units ...string) Sysfs {
		root := t.TempDir()
		for _, u := range units {
			os.MkdirAll(filepath.Join(root, "class/iommu", u), 0o755)
		}
		return Sysfs(root)
	}
	// AMD-Vi: units are named ivhdN and always remap interrupts when active.
	if err := mk("ivhd0", "ivhd1").interruptRemapping(); err != nil {
		t.Fatalf("an AMD IOMMU was refused: %v", err)
	}
	// A unit of a kind this code does not know is refused, not guessed about.
	if err := mk("ivhd0", "smmu0").interruptRemapping(); err == nil || !strings.Contains(err.Error(), "smmu0") {
		t.Fatalf("unknown unit: %v", err)
	}
	// No IOMMU at all is refused.
	if err := mk().interruptRemapping(); err == nil {
		t.Fatal("no IOMMU was accepted")
	}
}

// addCard adds a second graphics card in its own IOMMU group to a fakeSys tree.
func addCard(t *testing.T, s Sysfs, addr, vendor, device, driver, group string) {
	t.Helper()
	root := string(s)
	base := filepath.Join(root, "bus/pci/devices", addr)
	os.MkdirAll(base, 0o755)
	for k, v := range map[string]string{"vendor": vendor, "device": device, "class": "0x030000"} {
		os.WriteFile(filepath.Join(base, k), []byte(v+"\n"), 0o644)
	}
	if driver != "" {
		os.MkdirAll(filepath.Join(root, "bus/pci/drivers", driver), 0o755)
		os.Symlink("../../../bus/pci/drivers/"+driver, filepath.Join(base, "driver"))
	}
	os.Symlink("../../../kernel/iommu_groups/"+group, filepath.Join(base, "iommu_group"))
	os.MkdirAll(filepath.Join(root, "kernel/iommu_groups", group, "devices"), 0o755)
	os.Symlink("../../../../bus/pci/devices/"+addr, filepath.Join(root, "kernel/iommu_groups", group, "devices", addr))
}

func TestCardFunctions(t *testing.T) {
	want := "0000:01:00.0 0000:01:00.1"
	s := fakeSys(t)
	for _, card := range []string{CardAuto, "0000:01:00.0"} {
		got, err := s.CardFunctions(card)
		if err != nil || strings.Join(got, " ") != want {
			t.Errorf("%s: got %v, %v; want %s (bridge left out)", card, got, err, want)
		}
	}
	if _, err := s.CardFunctions("0000:00:17.0"); err == nil || !strings.Contains(err.Error(), "not a graphics card") {
		t.Errorf("storage controller accepted as a card: %v", err)
	}
	if _, err := s.CardFunctions("0000:09:00.0"); err == nil {
		t.Error("missing device accepted")
	}

	// Cards that VMs cannot use: another maker's, and one older than Turing.
	addCard(t, s, "0000:06:00.0", VendorAMD, "0x73bf", "amdgpu", "8")
	addCard(t, s, "0000:07:00.0", VendorNVIDIA, "0x1b80", "nvidia", "9")
	if got, err := s.CardFunctions(CardAuto); err != nil || strings.Join(got, " ") != want {
		t.Errorf("auto beside unsupported cards: got %v, %v; want %s", got, err, want)
	}

	addCard(t, s, "0000:05:00.0", VendorNVIDIA, "0x2204", "nvidia", "7")
	if _, err := s.CardFunctions(CardAuto); err == nil || !strings.Contains(err.Error(), "2 supported GPUs") {
		t.Errorf("auto picked a card among two untaken ones: %v", err)
	}
	if got, err := s.CardFunctions("0000:05:00.0"); err != nil || strings.Join(got, " ") != "0000:05:00.0" {
		t.Errorf("by address: %v, %v", got, err)
	}

	s = fakeSys(t)
	addCard(t, s, "0000:05:00.0", VendorNVIDIA, "0x2204", "vfio-pci", "7")
	if got, err := s.CardFunctions(CardAuto); err != nil || strings.Join(got, " ") != "0000:05:00.0" {
		t.Errorf("auto did not pick the taken card: %v, %v", got, err)
	}

	s = Sysfs(t.TempDir())
	addCard(t, s, "0000:05:00.0", VendorIntel, "0x3e92", "i915", "7")
	if got, err := s.CardFunctions(CardAuto); err == nil || !strings.Contains(err.Error(), Needs) {
		t.Errorf("auto on a host without a supported card: %v, %v", got, err)
	}
}

func TestSupported(t *testing.T) {
	for _, c := range []struct {
		name, vendor, device, class string
		want                        bool
	}{
		{"GTX 1650, Turing", "0x10de", "0x1f82", "0x030000", true},
		{"first Turing ID", "0x10de", "0x1e00", "0x030000", true},
		{"RTX 3070", "0x10de", "0x2484", "0x030000", true},
		{"A100, 3D controller", "0x10de", "0x20b0", "0x030200", true},
		{"RTX 5090", "0x10de", "0x2b85", "0x030000", true},
		{"GTX 1080, Pascal", "0x10de", "0x1b80", "0x030000", false},
		{"V100S, Volta", "0x10de", "0x1df6", "0x030200", false},
		{"NVIDIA audio function", "0x10de", "0x228b", "0x040300", false},
		{"AMD", VendorAMD, "0x73bf", "0x030000", false},
		{"Intel", VendorIntel, "0x3e92", "0x030000", false},
		{"no device ID", "0x10de", "", "0x030000", false},
	} {
		if got := (Device{Vendor: c.vendor, Device: c.device, Class: c.class}).Supported(); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestCardFunctionsRejectsMixedGroup(t *testing.T) {
	s := fakeSys(t)
	const storage = "0000:00:17.0"
	group := s.dev(storage, "iommu_group")
	if err := os.Remove(group); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../../kernel/iommu_groups/1", group); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(s.path("kernel", "iommu_groups", "2", "devices", storage)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../../../bus/pci/devices/"+storage, s.path("kernel", "iommu_groups", "1", "devices", storage)); err != nil {
		t.Fatal(err)
	}
	for _, card := range []string{CardAuto, "0000:01:00.0"} {
		got, err := s.CardFunctions(card)
		if len(got) != 0 || err == nil || !strings.Contains(err.Error(), storage) || !strings.Contains(err.Error(), "gpu.devices") {
			t.Errorf("%s: got %v, %v; want the mixed group refused", card, got, err)
		}
	}
}
