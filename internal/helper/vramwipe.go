package helper

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"scuro/internal/gpu"
	"scuro/internal/policy"
)

// The helper cannot authenticate wipe reports on the shared serial console.
// Treat every assignment as potentially dirty, including the first run after
// an upgrade or after returning a card from the host driver.
const (
	wipeOff       = "off"
	wipeFirstExit = "first,exit"
)

func vramWipeMode(mode string, hostOff bool) string {
	if mode == policy.VRAMWipeOff || (hostOff && mode != policy.VRAMWipeRequired) {
		return wipeOff
	}
	return wipeFirstExit
}

// wipeSupportError refuses a GPU VM whose memory wipe would be on but cannot
// run, because the wipe tool exists for NVIDIA cards only so far. vendors are
// the PCI vendor IDs of the VM's GPU functions. A VM that has opted out of
// the wipe (policy off_insecure, or the host switch) is not refused; the
// usual warning applies.
func wipeSupportError(mode string, hostOff bool, vendors, devices []string) error {
	if vramWipeMode(mode, hostOff) == wipeOff {
		return nil
	}
	// The current CUDA tool wipes device 0 only. Count physical PCI slots,
	// not functions, so a card and its audio function remain supported.
	slots := map[string]bool{}
	for _, addr := range devices {
		if !policy.ValidPCIAddr(addr) {
			return fmt.Errorf("helper: invalid GPU address %q", addr)
		}
		slots[addr[:len(addr)-2]] = true
	}
	if len(slots) > 1 {
		return fmt.Errorf("helper: GPU memory wipe supports one physical card per VM. Multiple cards need gpu.vram_wipe %q until every card can be verified wiped", policy.VRAMWipeOff)
	}
	for _, v := range vendors {
		if strings.EqualFold(v, gpu.VendorNVIDIA) {
			continue
		}
		return fmt.Errorf("helper: GPU memory wipe is not available for %s cards yet. To run without it, set gpu.vram_wipe to %q in the policy",
			gpu.VendorName(v), policy.VRAMWipeOff)
	}
	return nil
}

// dirtyMarks keeps one root-owned file per card in a directory, so the marks
// survive a helper restart.
type dirtyMarks struct {
	dir         string
	requireRoot bool
}

func (d dirtyMarks) file(addr string) (string, error) {
	if !policy.ValidPCIAddr(addr) {
		return "", fmt.Errorf("vram wipe: bad PCI address %q", addr)
	}
	return filepath.Join(d.dir, strings.ReplaceAll(addr, ":", "_")), nil
}

// Any reports whether any of addrs is marked. A mark the helper cannot read
// counts as set: when in doubt, wipe.
func (d dirtyMarks) Any(addrs []string) bool {
	for _, a := range addrs {
		p, err := d.file(a)
		if err != nil {
			return true
		}
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}

// Set marks all of addrs. It fails if a mark cannot be written, because a
// card that can't be tracked must not be used.
func (d dirtyMarks) Set(addrs []string) error {
	if err := os.MkdirAll(d.dir, 0o700); err != nil {
		return err
	}
	if err := checkOwned(d.dir, true, d.requireRoot); err != nil {
		return fmt.Errorf("vram wipe: %w", err)
	}
	for _, a := range addrs {
		p, err := d.file(a)
		if err != nil {
			return err
		}
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			return err
		}
		serr := f.Sync()
		if err := errors.Join(serr, f.Close()); err != nil {
			return err
		}
	}
	return nil
}

// handedCards are the cards an operator handed over to VMs one at a time (the
// root script packaging/gpu-host.sh writes one root-owned file per card). A
// card that is handed over stays on vfio-pci when its VM ends instead of going
// back to the host driver.
type handedCards struct {
	dir         string
	requireRoot bool
}

// Of returns those of addrs that are handed over. A mark that is not a plain
// file owned by root (when root is required), or sits in a directory that is
// not, does not count.
func (h handedCards) Of(addrs []string) []string {
	if h.dir == "" {
		return nil
	}
	if err := checkOwned(h.dir, true, h.requireRoot); err != nil {
		return nil
	}
	var out []string
	for _, a := range addrs {
		if !policy.ValidPCIAddr(a) {
			continue
		}
		p := filepath.Join(h.dir, strings.ReplaceAll(a, ":", "_"))
		if checkOwned(p, false, h.requireRoot) == nil {
			out = append(out, a)
		}
	}
	return out
}
