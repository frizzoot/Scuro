package helper

import (
	"slices"
	"strings"

	"scuro/internal/helperipc"
)

// cardState decides what to call a card. holder is the VM the helper has the
// card reserved for ("" if none) and running says whether that VM still runs.
func cardState(driver, holder string, supported, running, dirty bool) string {
	switch {
	case holder != "" && running:
		return helperipc.CardHeld
	case holder != "":
		return helperipc.CardQuarantined
	case !supported:
		return helperipc.CardUnsupported
	case driver == "":
		return helperipc.CardUnbound
	case driver != "vfio-pci":
		return helperipc.CardHost
	case dirty:
		return helperipc.CardDirty
	}
	return helperipc.CardFree
}

// cards describes every graphics card on the host. Reading it changes nothing.
func (s *Server) cards() []helperipc.GPUCard {
	devs, err := s.cfg.Sysfs.Display()
	if err != nil {
		return nil
	}
	marks := dirtyMarks{dir: s.cfg.VRAMDirtyDir, requireRoot: s.cfg.requireRoot()}
	out := make([]helperipc.GPUCard, 0, len(devs))
	for _, d := range devs {
		c := helperipc.GPUCard{Addr: d.Addr, ID: strings.TrimPrefix(d.Vendor, "0x") + ":" + strings.TrimPrefix(d.Device, "0x"), Group: d.Group, Driver: d.Driver}
		c.Displays = s.cfg.Sysfs.Connected(d.Addr)
		all := []string{d.Addr}
		if d.Group >= 0 {
			members, _ := s.cfg.Sysfs.GroupMembers(d.Group)
			for _, m := range members {
				if m == d.Addr {
					continue
				}
				if o, err := s.cfg.Sysfs.Info(m); err == nil && !o.IsBridge() {
					c.Others = append(c.Others, m)
					all = append(all, m)
				}
			}
		}
		if d.Supported() {
			c.Problems = s.cfg.Sysfs.Preflight(all).Problems
		}
		s.mu.Lock()
		holder, running := "", false
		for _, a := range all {
			if h, ok := s.gpus[a]; ok {
				holder = h
				c.HoldReason = s.holds[a]
				vm := s.vms[h]
				running = vm != nil && slices.Contains(vm.info.GPUs, a)
				break
			}
		}
		s.mu.Unlock()
		c.Holder = holder
		c.State = cardState(d.Driver, holder, d.Supported(), running, marks.Any(all))
		out = append(out, c)
	}
	return out
}
