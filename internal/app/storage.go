package app

import (
	"errors"
	"os/user"
	"slices"
	"sort"
	"strconv"
	"sync"

	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// StorageData is one read of everything the screen shows.
type StorageData struct {
	Images []helperipc.ImageInfo
	Vaults []helperipc.VaultInfo
	Disks  []helperipc.DiskInfo
	Cards  []helperipc.GPUCard
	VMs    []helperipc.VMInfo
	// Unread are saved VMs that exist but cannot be used.
	Unread []helperipc.Unread
	// Kernels and ImageKernels are read from files on this machine, not from
	// the daemon: the guest kernels, and which kernel each image boots.
	Kernels      []KernelInfo
	ImageKernels []ImageKernel
	// CardsErr is why the graphics cards could not be read. Cards is then
	// empty but not known to be empty.
	CardsErr error
}

// VMOfName finds the VM (running or saved) called name.
func VMOfName(vms []helperipc.VMInfo, name string) (helperipc.VMInfo, bool) {
	for _, v := range vms {
		if v.Name == name {
			return v, true
		}
	}
	return helperipc.VMInfo{}, false
}

// IsUnread reports whether unread has name.
func IsUnread(unread []helperipc.Unread, name string) bool {
	return slices.ContainsFunc(unread, func(u helperipc.Unread) bool { return u.Name == name })
}

// ImageUsers lists the VMs, running or saved, that boot from image.
func ImageUsers(vms []helperipc.VMInfo, image string) []string {
	var out []string
	for _, v := range vms {
		if v.Image == image {
			out = append(out, v.Name)
		}
	}
	sort.Strings(out)
	return out
}

// ReadStorage reads everything the screen needs.
func ReadStorage(be Backend, force bool) (*StorageData, error) {
	var d StorageData
	get := func(req helperipc.Request) (*helperipc.Response, error) {
		resp, err := be(req)
		if err == nil && resp.Error != "" {
			err = errors.New(resp.Error)
		}
		return resp, err
	}
	r, err := get(helperipc.Request{Op: helperipc.OpImages})
	if err != nil {
		return nil, err
	}
	d.Images = r.Images
	// Overlap local kernel inspection with the remaining daemon RPCs.
	var kwg sync.WaitGroup
	kwg.Add(1)
	go func() {
		defer kwg.Done()
		d.Kernels, d.ImageKernels = cachedKernels(force)
	}()
	if r, err = get(helperipc.Request{Op: helperipc.OpVaults}); err != nil {
		kwg.Wait()
		return nil, err
	}
	d.Vaults = r.Vaults
	if r, err = get(helperipc.Request{Op: helperipc.OpDisks}); err != nil {
		kwg.Wait()
		return nil, err
	}
	d.Disks = r.Disks
	if r, err = get(helperipc.Request{Op: helperipc.OpList, All: true}); err != nil {
		kwg.Wait()
		return nil, err
	}
	d.VMs, d.Unread = r.VMs, r.Unread
	// The cards are extra: a daemon without the request still shows the rest.
	if r, err = get(helperipc.Request{Op: helperipc.OpGPUs}); err == nil {
		d.Cards = r.Cards
	} else {
		d.CardsErr = err
	}
	kwg.Wait()
	return &d, nil
}

// VMColumn says what the VM of that name is, for a vault or a disk: running,
// paused, stopped (saved), one that cannot be used, or none (the vault or disk
// was left behind).
func VMColumn(vms []helperipc.VMInfo, unread []helperipc.Unread, name string) (string, string) {
	v, ok := VMOfName(vms, name)
	if !ok && IsUnread(unread, name) {
		return "Cannot be used", term.AnsiYellow
	}
	if !ok {
		return "No VM", term.AnsiYellow
	}
	switch State(v) {
	case helperipc.StateRunning:
		return "Running", term.AnsiGreen
	case helperipc.StatePaused:
		return "Paused", term.AnsiCyan
	}
	return "Stopped", ""
}

// LookupUser finds a host user by uid. The website's dashboard demo replaces
// it, so its sample owners do not depend on the machine that draws them.
var LookupUser = user.LookupId

func VaultOwner(uid int) string {
	if uid < 0 {
		return "unknown"
	}
	if uid == 0 {
		return "root"
	}
	if u, err := LookupUser(strconv.Itoa(uid)); err == nil {
		return term.Clean(u.Username)
	}
	return "uid " + strconv.Itoa(uid)
}
