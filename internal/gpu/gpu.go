// Package gpu checks that a host can pass a PCI device to a VM safely and
// moves devices between their host driver and vfio-pci.
//
// All sysfs access goes through a root path so tests can run against a
// fake tree. Only the privileged helper calls Bind and Release.
package gpu

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Sysfs is a sysfs tree, normally "/sys".
type Sysfs string

func (s Sysfs) path(parts ...string) string {
	return filepath.Join(append([]string{string(s)}, parts...)...)
}

func (s Sysfs) dev(addr string, parts ...string) string {
	return s.path(append([]string{"bus", "pci", "devices", addr}, parts...)...)
}

func (s Sysfs) read(p string) (string, error) {
	b, err := os.ReadFile(p)
	return strings.TrimSpace(string(b)), err
}

// write writes one value to a sysfs attribute. Sysfs attributes must be
// written in a single write call and must already exist.
func (s Sysfs) write(p, v string) error {
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	_, werr := f.Write([]byte(v))
	cerr := f.Close()
	if werr != nil {
		return fmt.Errorf("write %s: %w", p, werr)
	}
	return cerr
}

// Device is one PCI function as found on the host.
type Device struct {
	Addr   string
	Vendor string // "0x10de"
	Device string
	Class  string // "0x030000"
	Driver string // "" when unbound
	Group  int
}

// PCI vendor IDs of the GPU makers Scuro knows by name.
const (
	VendorNVIDIA = "0x10de"
	VendorAMD    = "0x1002"
	VendorIntel  = "0x8086"
)

// VendorName returns a short name for a PCI vendor ID such as "0x10de", or
// the ID itself when the vendor is not one Scuro knows.
func VendorName(id string) string {
	switch strings.ToLower(id) {
	case VendorNVIDIA:
		return "NVIDIA"
	case VendorAMD:
		return "AMD"
	case VendorIntel:
		return "Intel"
	}
	return id
}

// IsBridge reports whether d is a PCI-to-PCI bridge (or root port). Bridges
// share a group with the device behind them but are never passed through.
func (d Device) IsBridge() bool { return strings.HasPrefix(d.Class, "0x0604") }

// IsDisplay reports whether d is a display controller (VGA, 3D, other).
func (d Device) IsDisplay() bool { return strings.HasPrefix(d.Class, "0x03") }

// Needs says which GPUs a VM can use. Every message about another card ends
// with it.
const Needs = "Scuro VMs can use only NVIDIA GPUs of the Turing generation (GTX 16, RTX 20) or newer"

// firstTuring is the lowest PCI device ID of a card that NVIDIA's open kernel
// modules support, and the guest driver uses these modules.
const firstTuring = 0x1e00

// Supported reports whether a VM can use the graphics card d. The guest driver
// and the memory wipe exist only for the cards that Needs names.
// packaging/gpu-host.sh has the same check.
func (d Device) Supported() bool {
	id, err := strconv.ParseUint(strings.TrimPrefix(d.Device, "0x"), 16, 16)
	return d.IsDisplay() && strings.EqualFold(d.Vendor, VendorNVIDIA) && err == nil && id >= firstTuring
}

// UnsupportedError refuses the graphics card at addr. vendor is its PCI vendor
// ID.
func UnsupportedError(addr, vendor string) error {
	return fmt.Errorf("gpu: the GPU at %s (%s) is not supported. %s", addr, VendorName(vendor), Needs)
}

// Info reads one device.
func (s Sysfs) Info(addr string) (Device, error) {
	d := Device{Addr: addr}
	if _, err := os.Stat(s.dev(addr)); err != nil {
		return d, fmt.Errorf("gpu: no PCI device %s", addr)
	}
	var err error
	if d.Vendor, err = s.read(s.dev(addr, "vendor")); err != nil {
		return d, err
	}
	if d.Device, err = s.read(s.dev(addr, "device")); err != nil {
		return d, err
	}
	if d.Class, err = s.read(s.dev(addr, "class")); err != nil {
		return d, err
	}
	if link, err := os.Readlink(s.dev(addr, "driver")); err == nil {
		d.Driver = filepath.Base(link)
	}
	link, err := os.Readlink(s.dev(addr, "iommu_group"))
	if err != nil {
		return d, fmt.Errorf("gpu: %s has no IOMMU group (is the IOMMU enabled?)", addr)
	}
	if d.Group, err = strconv.Atoi(filepath.Base(link)); err != nil {
		return d, fmt.Errorf("gpu: %s: bad iommu_group link %q", addr, link)
	}
	return d, nil
}

// Display lists the display controllers (graphics cards) on the host, sorted
// by address. A card with no readable IOMMU group is listed with Group -1.
func (s Sysfs) Display() ([]Device, error) {
	ents, err := os.ReadDir(s.path("bus", "pci", "devices"))
	if err != nil {
		return nil, err
	}
	var out []Device
	for _, e := range ents {
		d, err := s.Info(e.Name())
		if d.Class == "" {
			continue
		}
		if err != nil {
			d.Group = -1
		}
		if d.IsDisplay() {
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Addr < out[j].Addr })
	return out, nil
}

// Connected lists the display outputs of one card that have a monitor
// attached, such as "DP-1" or "HDMI-A-1", sorted. It reads the kernel's DRM
// connector status. A card whose driver exposes no connectors (for example one
// on vfio-pci, or NVIDIA without modesetting) reports none, which means "not
// known to have a monitor", not "no monitor".
func (s Sysfs) Connected(addr string) []string {
	cards, err := os.ReadDir(s.dev(addr, "drm"))
	if err != nil {
		return nil
	}
	var out []string
	for _, c := range cards {
		if !strings.HasPrefix(c.Name(), "card") {
			continue
		}
		conns, err := os.ReadDir(s.dev(addr, "drm", c.Name()))
		if err != nil {
			continue
		}
		for _, n := range conns {
			prefix := c.Name() + "-"
			if !strings.HasPrefix(n.Name(), prefix) {
				continue
			}
			if st, err := s.read(s.dev(addr, "drm", c.Name(), n.Name(), "status")); err == nil && st == "connected" {
				out = append(out, strings.TrimPrefix(n.Name(), prefix))
			}
		}
	}
	sort.Strings(out)
	return out
}

// GroupMembers lists the PCI addresses in an IOMMU group, sorted.
func (s Sysfs) GroupMembers(group int) ([]string, error) {
	ents, err := os.ReadDir(s.path("kernel", "iommu_groups", strconv.Itoa(group), "devices"))
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ents))
	for _, e := range ents {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out, nil
}

// Report is the result of a preflight check.
type Report struct {
	Devices  []Device // requested devices
	Bridges  []Device // bridges sharing their groups, left on the host
	Problems []string // empty means passthrough is safe to attempt
}

// OK reports whether the preflight found no problems.
func (r Report) OK() bool { return len(r.Problems) == 0 }

// Preflight checks that the host can isolate the given devices:
//   - an IOMMU is active, with interrupt remapping on Intel;
//   - vfio_iommu_type1 does not allow unsafe interrupts;
//   - every non-bridge device in each requested device's IOMMU group is
//     also requested, so no device is left on the host with DMA access to
//     the guest's group.
func (s Sysfs) Preflight(addrs []string) Report {
	var r Report
	bad := func(format string, a ...any) { r.Problems = append(r.Problems, fmt.Sprintf(format, a...)) }

	if ents, err := os.ReadDir(s.path("kernel", "iommu_groups")); err != nil || len(ents) == 0 {
		bad("no IOMMU groups: enable VT-d/AMD-Vi in firmware and boot with intel_iommu=on or amd_iommu=on")
	}
	if err := s.interruptRemapping(); err != nil {
		bad("%v", err)
	}
	if v, err := s.read(s.path("module", "vfio_iommu_type1", "parameters", "allow_unsafe_interrupts")); err == nil && v != "N" {
		bad("vfio_iommu_type1 allow_unsafe_interrupts is %q; it must be N", v)
	}

	want := map[string]bool{}
	for _, a := range addrs {
		want[a] = true
	}
	groups := map[int]bool{}
	for _, a := range addrs {
		d, err := s.Info(a)
		if err != nil {
			bad("%v", err)
			continue
		}
		if d.IsBridge() {
			bad("%s is a PCI bridge; bridges are never passed through", a)
		}
		r.Devices = append(r.Devices, d)
		groups[d.Group] = true
	}
	for g := range groups {
		members, err := s.GroupMembers(g)
		if err != nil {
			bad("IOMMU group %d: %v", g, err)
			continue
		}
		for _, m := range members {
			if want[m] {
				continue
			}
			d, err := s.Info(m)
			if err != nil {
				bad("IOMMU group %d: %v", g, err)
				continue
			}
			if d.IsBridge() {
				r.Bridges = append(r.Bridges, d)
				continue
			}
			bad("IOMMU group %d also contains %s (class %s, driver %q); list it in gpu.devices or use a slot with a clean group",
				g, m, d.Class, d.Driver)
		}
	}
	return r
}

// interruptRemapping checks for IOMMU interrupt remapping. Without it a
// passed-through device can forge MSIs to the host.
func (s Sysfs) interruptRemapping() error {
	ents, err := os.ReadDir(s.path("class", "iommu"))
	if err != nil || len(ents) == 0 {
		return errors.New("no IOMMU units in /sys/class/iommu")
	}
	for _, e := range ents {
		name := e.Name()
		switch {
		case strings.HasPrefix(name, "dmar"):
			v, err := s.read(s.path("class", "iommu", name, "intel-iommu", "ecap"))
			if err != nil {
				return fmt.Errorf("%s: cannot read ecap: %v", name, err)
			}
			ecap, err := strconv.ParseUint(strings.TrimPrefix(v, "0x"), 16, 64)
			if err != nil {
				return fmt.Errorf("%s: bad ecap %q", name, v)
			}
			if ecap&(1<<3) == 0 { // ECAP.IR
				return fmt.Errorf("%s does not support interrupt remapping", name)
			}
		case strings.HasPrefix(name, "ivhd"):
			// AMD-Vi always provides interrupt remapping when active.
		default:
			return fmt.Errorf("unknown IOMMU unit %s. Refusing to guess about interrupt remapping", name)
		}
	}
	return nil
}

const vfioDriver = "vfio-pci"

// BindError records whether a sysfs write was attempted. A failed write can
// leave partial device state, so the helper must keep the reservation in that case.
type BindError struct {
	Err            error
	MayHaveChanged bool
}

func (e *BindError) Error() string { return e.Err.Error() }
func (e *BindError) Unwrap() error { return e.Err }

func checkBindDriver(d Device) error {
	// Unbinding a display device from a live graphics driver can block
	// indefinitely. Require the host to release it first.
	if d.IsDisplay() && d.Driver != "" && d.Driver != vfioDriver {
		return fmt.Errorf("gpu: %s is in use by the host %s driver. Take it for VMs with: scuro gpu take %s", d.Addr, d.Driver, d.Addr)
	}
	return nil
}

// Bind moves each device to vfio-pci. It returns the drivers the devices
// had, for Release. Devices already on vfio-pci are left alone. Callers
// must have passed Preflight first.
func (s Sysfs) Bind(addrs []string) (orig map[string]string, err error) {
	orig = make(map[string]string, len(addrs))
	mayHaveChanged := false
	defer func() {
		if err != nil {
			err = &BindError{Err: err, MayHaveChanged: mayHaveChanged}
		}
	}()
	// Check every function before writing any of them. An audio function
	// may precede the display function that still belongs to the host.
	for _, a := range addrs {
		d, err := s.Info(a)
		if err != nil {
			return orig, err
		}
		if err := checkBindDriver(d); err != nil {
			return orig, err
		}
	}
	for _, a := range addrs {
		d, err := s.Info(a)
		if err != nil {
			return orig, err
		}
		orig[a] = d.Driver
		if d.Driver == vfioDriver {
			continue
		}
		// Recheck in case the host attached a driver since the group check.
		if err := checkBindDriver(d); err != nil {
			return orig, err
		}
		mayHaveChanged = true
		if err := s.write(s.dev(a, "driver_override"), vfioDriver); err != nil {
			return orig, err
		}
		if d.Driver != "" {
			if err := s.write(s.path("bus", "pci", "drivers", d.Driver, "unbind"), a); err != nil {
				return orig, err
			}
		}
		if err := s.write(s.path("bus", "pci", "drivers_probe"), a); err != nil {
			return orig, err
		}
		if err := s.waitDriver(a, vfioDriver); err != nil {
			return orig, err
		}
	}
	return orig, nil
}

// ReleaseKeeping resets the devices and lets the host drivers probe again.
// Devices in keep stay on vfio-pci, and so does every device of a card that
// did not reset: it can still hold the VM's state or DMA, so no host driver
// may take it. Reset does not guarantee a VRAM wipe.
func (s Sysfs) ReleaseKeeping(addrs, keep []string) error {
	unreset, errs := s.resetSlots(addrs)
	for _, a := range addrs {
		if slices.Contains(keep, a) || unreset[slotOf(a)] {
			continue
		}
		d, err := s.Info(a)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if d.Driver == vfioDriver {
			if err := s.write(s.path("bus", "pci", "drivers", vfioDriver, "unbind"), a); err != nil {
				errs = append(errs, err)
				continue
			}
		}
		if err := s.write(s.dev(a, "driver_override"), "\n"); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := s.write(s.path("bus", "pci", "drivers_probe"), a); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// resetSlots resets every physical slot (domain:bus:device) in addrs and
// returns the slots that did not reset. The slot's first function, the GPU
// itself on a graphics card, must reset. The other functions often have no
// reset of their own: on an RTX 3070 the audio function (.1) has no reset file
// because the GPU function's bus reset covers it. One that has its own reset
// needs it, since a function-level reset covers only that function.
func (s Sysfs) resetSlots(addrs []string) (unreset map[string]bool, errs []error) {
	unreset = map[string]bool{}
	first := map[string]bool{}
	for _, a := range slices.Sorted(slices.Values(addrs)) {
		k := slotOf(a)
		lead := !first[k]
		first[k] = true
		if err := s.Reset(a); err != nil && (lead || !errors.Is(err, errNoReset)) {
			unreset[k] = true
			errs = append(errs, err)
		}
	}
	return unreset, errs
}

// slotOf returns the domain:bus:device part of a PCI address.
func slotOf(addr string) string {
	if i := strings.LastIndexByte(addr, '.'); i >= 0 {
		return addr[:i]
	}
	return addr
}

var errNoReset = errors.New("no reset method")

// Reset asks the kernel to reset one function, using whatever method the
// kernel picked (FLR, PM or bus reset).
func (s Sysfs) Reset(addr string) error {
	p := s.dev(addr, "reset")
	if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("gpu: %s has %w", addr, errNoReset)
	} else if err != nil {
		return fmt.Errorf("gpu: %s did not reset: %w", addr, err)
	}
	if err := s.write(p, "1"); err != nil {
		return fmt.Errorf("gpu: %s did not reset: %w", addr, err)
	}
	return nil
}

func (s Sysfs) waitDriver(addr, want string) error {
	for i := 0; i < 50; i++ {
		if d, err := s.Info(addr); err == nil && d.Driver == want {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return fmt.Errorf("gpu: %s did not bind to %s", addr, want)
}

// CardAuto asks CardFunctions for the host's card.
const CardAuto = "auto"

// CardFunctions resolves a policy's gpu.card to the PCI functions of one
// card. It rejects groups that contain another device, apart from bridges.
// card is "auto" or the address of a display
// controller. "auto" takes the only supported card with an IOMMU group, or,
// when there are several, the only one already bound to vfio-pci (handed over
// with `scuro gpu take`).
func (s Sysfs) CardFunctions(card string) ([]string, error) {
	var d Device
	if card == CardAuto {
		all, err := s.Display()
		if err != nil {
			return nil, fmt.Errorf("gpu: cannot list graphics cards: %w", err)
		}
		var usable, taken []Device
		var names []string
		supported := false
		for _, c := range all {
			if !c.Supported() {
				continue
			}
			supported = true
			if c.Group < 0 {
				continue
			}
			usable = append(usable, c)
			names = append(names, c.Addr)
			if c.Driver == "vfio-pci" {
				taken = append(taken, c)
			}
		}
		switch {
		case !supported:
			return nil, errors.New("gpu: this host has no supported GPU. " + Needs)
		case len(usable) == 0:
			return nil, errors.New("gpu: no graphics card with an IOMMU group on this host (is the IOMMU enabled?)")
		case len(usable) == 1:
			d = usable[0]
		case len(taken) == 1:
			d = taken[0]
		default:
			return nil, fmt.Errorf("gpu: this host has %d supported GPUs (%s). Hand one over with scuro gpu take, or set gpu.card to its address", len(usable), strings.Join(names, ", "))
		}
	} else {
		var err error
		if d, err = s.Info(card); err != nil {
			return nil, err
		}
		if !d.IsDisplay() {
			return nil, fmt.Errorf("gpu: %s is not a graphics card (class %s)", card, d.Class)
		}
	}
	members, err := s.GroupMembers(d.Group)
	if err != nil {
		return nil, fmt.Errorf("gpu: cannot read IOMMU group %d of %s: %w", d.Group, d.Addr, err)
	}
	var out []string
	found := false
	for _, m := range members {
		info, err := s.Info(m)
		if err != nil {
			return nil, err
		}
		if info.IsBridge() {
			continue
		}
		if info.Group != d.Group {
			return nil, fmt.Errorf("gpu: IOMMU group %d changed while selecting %s", d.Group, d.Addr)
		}
		if slotOf(m) != slotOf(d.Addr) {
			return nil, fmt.Errorf("gpu: IOMMU group %d of %s also contains %s. Use a dedicated group or list the devices explicitly in gpu.devices", d.Group, d.Addr, m)
		}
		found = found || m == d.Addr
		out = append(out, m)
	}
	if !found {
		return nil, fmt.Errorf("gpu: %s is missing from IOMMU group %d", d.Addr, d.Group)
	}
	return out, nil
}
