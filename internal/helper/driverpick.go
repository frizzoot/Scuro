package helper

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"scuro/internal/gpu"
	"scuro/internal/imagesig"
	"scuro/internal/policy"
	"scuro/internal/vm"
)

// DriverAuto is the gpu.driver value that lets the helper pick the volume.
const DriverAuto = "auto"

// driverVendor maps PCI vendor IDs to the driver volume's vendor name.
var driverVendor = map[string]string{gpu.VendorNVIDIA: "nvidia"}

// card is what the driver choice needs to know about one passed-through GPU.
type card struct{ Addr, Vendor, Device string }

// resolveGPU expands a card to the PCI functions on this host. It refuses a
// graphics card that VMs cannot use, before anything else looks at the card.
func (s *Server) resolveGPU(p *policy.Policy) error {
	if p.GPU.Card != "" {
		devices, err := s.cfg.Sysfs.CardFunctions(p.GPU.Card)
		if err != nil {
			return fmt.Errorf("helper: gpu.card: %w", err)
		}
		p.GPU.Devices = devices
	}
	for _, addr := range p.GPU.Devices {
		// The preflight reports a device that cannot be read.
		if d, _ := s.cfg.Sysfs.Info(addr); d.IsDisplay() && !d.Supported() {
			return fmt.Errorf("helper: %w", gpu.UnsupportedError(addr, d.Vendor))
		}
	}
	return nil
}

func (s *Server) startDriver(p *policy.Policy, img *Image, recorded string, keys []imagesig.PublicKey) (*vm.Volume, error) {
	var cards []card
	for _, addr := range p.GPU.Devices {
		d, err := s.cfg.Sysfs.Info(addr)
		if err != nil {
			return nil, err
		}
		if d.IsDisplay() {
			cards = append(cards, card{Addr: addr, Vendor: d.Vendor, Device: d.Device})
		}
	}
	want := p.GPU.Driver
	if want == DriverAuto && recorded != "" {
		want = recorded
	}
	v, err := pickDriver(s.cfg.VolumesDir, want, img.KernelSHA256, cards, s.cfg.requireRoot(), keys)
	if err != nil {
		return nil, fmt.Errorf("helper: GPU driver: %w", err)
	}
	return v, nil
}

// pickDriver resolves a policy's gpu.driver to an installed, signed driver
// volume. "auto" picks, among the volumes built for the booted kernel and
// covering every card, the one listing the cards' device IDs (it carries
// only their firmware), then the newest driver version and revision.
func pickDriver(volumesDir, want, kernelSHA string, cards []card, requireRoot bool, keys []imagesig.PublicKey) (*vm.Volume, error) {
	if want != DriverAuto {
		v, m, err := loadVolume(volumesDir, want, DriverMount, requireRoot, keys)
		if err != nil {
			return nil, err
		}
		if m.Driver == nil {
			return nil, fmt.Errorf("volume %s is not a GPU driver", want)
		}
		if m.Driver.KernelSHA256 != kernelSHA {
			return nil, fmt.Errorf("volume %s was built for another kernel", want)
		}
		for _, c := range cards {
			if driverVendor[c.Vendor] != m.Driver.Vendor || !coversAll(m.Driver, []card{c}) {
				return nil, fmt.Errorf("volume %s does not support the GPU at %s", want, c.Addr)
			}
		}
		return v, nil
	}
	if len(cards) == 0 {
		return nil, errors.New("gpu.driver \"auto\" needs a GPU in the policy")
	}
	vendor := driverVendor[cards[0].Vendor]
	for _, c := range cards {
		if driverVendor[c.Vendor] != vendor || vendor == "" {
			return nil, gpu.UnsupportedError(c.Addr, c.Vendor)
		}
	}
	ents, err := os.ReadDir(volumesDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var best *vm.Volume
	var bestMeta *DriverMeta
	var skipped []string
	for _, e := range ents {
		if !e.IsDir() || !policy.ValidName(e.Name()) {
			continue
		}
		v, m, err := loadVolume(volumesDir, e.Name(), DriverMount, requireRoot, keys)
		if err != nil || m.Driver == nil {
			continue // not a usable driver volume; a named one reports why
		}
		d := m.Driver
		if d.Vendor != vendor {
			continue
		}
		if d.KernelSHA256 != kernelSHA {
			skipped = append(skipped, e.Name())
			continue
		}
		if !coversAll(d, cards) {
			continue
		}
		if best == nil || betterDriver(d, bestMeta) {
			best, bestMeta = v, d
		}
	}
	if best == nil {
		msg := fmt.Sprintf("no installed %s driver volume fits this kernel and card", vendor)
		if len(skipped) > 0 {
			msg += fmt.Sprintf(" (%s: built for another kernel)", strings.Join(skipped, ", "))
		}
		return nil, errors.New(msg + ". Build one with: scuro gpu setup")
	}
	return best, nil
}

func coversAll(d *DriverMeta, cards []card) bool {
	if len(d.Devices) == 0 {
		return true
	}
	for _, c := range cards {
		if !slices.ContainsFunc(d.Devices, func(r string) bool { return deviceInRange(c.Device, r) }) {
			return false
		}
	}
	return true
}

// deviceInRange matches a PCI device ID ("0x2484") against one entry of a
// driver's device list: an ID, or an inclusive range "0x2200-0x2fff".
func deviceInRange(dev, r string) bool {
	id, err := strconv.ParseUint(strings.TrimPrefix(dev, "0x"), 16, 16)
	if err != nil {
		return false
	}
	lo, hi, isRange := strings.Cut(r, "-")
	if !isRange {
		hi = lo
	}
	a, err1 := strconv.ParseUint(strings.TrimPrefix(lo, "0x"), 16, 16)
	b, err2 := strconv.ParseUint(strings.TrimPrefix(hi, "0x"), 16, 16)
	return err1 == nil && err2 == nil && a <= id && id <= b
}

// betterDriver prefers a volume made for the cards' generation, then a
// newer driver, then newer files of Scuro, then the shorter device list.
func betterDriver(a, b *DriverMeta) bool {
	if (len(a.Devices) > 0) != (len(b.Devices) > 0) {
		return len(a.Devices) > 0
	}
	if c := compareVersions(a.Version, b.Version); c != 0 {
		return c > 0
	}
	if a.Revision != b.Revision {
		return a.Revision > b.Revision
	}
	return len(a.Devices) < len(b.Devices)
}

// compareVersions compares dotted numeric versions such as 595.112.07.
func compareVersions(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < max(len(as), len(bs)); i++ {
		var x, y int
		if i < len(as) {
			x, _ = strconv.Atoi(as[i])
		}
		if i < len(bs) {
			y, _ = strconv.Atoi(bs[i])
		}
		if x != y {
			if x > y {
				return 1
			}
			return -1
		}
	}
	return 0
}
