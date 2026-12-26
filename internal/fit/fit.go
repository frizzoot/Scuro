// Package fit answers one question before Scuro starts something large: does
// it fit on this host right now? It compares what an operation will use,
// memory and disk space, with what the host has free, and says in plain words
// what is missing. It changes nothing.
//
// The check is a guard against the common mistake (a disk copy or a VM that
// cannot fit), not a reservation: another process can use the space a moment
// later, and memory a guest never touches is not used. It therefore refuses
// only when the need clearly exceeds what is free.
package fit

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// QEMUOverheadMiB is what QEMU itself uses beside the guest's memory (device
// models, page tables, the helper's buffers). An estimate.
const QEMUOverheadMiB = 256

// diskReserve is left free after a disk write, so a full file system does not
// stop the host's own services.
const diskReserve = 64 << 20

// Space is the room on the file system that holds a path.
type Space struct {
	Free uint64 // bytes a normal write can still use
	ID   uint64 // identifies the file system, so two paths on one are counted together
}

// Host is what the host has free. The zero value knows nothing and approves
// everything, so a failed read never blocks work.
type Host struct {
	MemAvailKiB uint64
	Space       func(dir string) (Space, bool)
}

// Current reads the running host.
func Current() Host {
	return Host{MemAvailKiB: memAvailKiB("/proc/meminfo"), Space: spaceOf}
}

func memAvailKiB(path string) uint64 {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 && f[0] == "MemAvailable:" {
			n, _ := strconv.ParseUint(f[1], 10, 64)
			return n
		}
	}
	return 0
}

// spaceOf measures the nearest existing directory at or above dir, so a path
// that does not exist yet (a VM's state directory) is measured where it will
// be created.
func spaceOf(dir string) (Space, bool) {
	for p := filepath.Clean(dir); ; p = filepath.Dir(p) {
		var st syscall.Statfs_t
		if err := syscall.Statfs(p, &st); err == nil {
			var fi syscall.Stat_t
			if syscall.Stat(p, &fi) != nil {
				return Space{}, false
			}
			block := st.Frsize
			if block == 0 {
				block = st.Bsize
			}
			return Space{Free: st.Bavail * uint64(block), ID: uint64(fi.Dev)}, true
		}
		if p == "/" || p == "." {
			return Space{}, false
		}
	}
}

// Disk is room an operation needs in a directory.
type Disk struct {
	Dir   string `json:"path"`
	Bytes uint64 `json:"required_bytes"`
	What  string `json:"purpose"`
}

// Need is what an operation will use.
type Need struct {
	Who    string // "VM web", "the import"
	MemMiB uint64 // memory for a guest; QEMU's own overhead is added
	Disks  []Disk
}

// Assessment is a point-in-time comparison. Zero available memory means the
// host could not be measured. Disk measurements use the Measured field.
type Assessment struct {
	GuestMemoryMiB     uint64       `json:"guest_memory_mib"`
	QEMUOverheadMiB    uint64       `json:"qemu_overhead_mib"`
	AvailableMemoryKiB uint64       `json:"available_memory_kib"`
	Filesystems        []Filesystem `json:"filesystems"`
	Problems           []string     `json:"problems"`
}

// Filesystem groups allocations that draw from the same free space.
type Filesystem struct {
	Measured      bool   `json:"measured"`
	FreeBytes     uint64 `json:"free_bytes"`
	RequiredBytes uint64 `json:"required_bytes"`
	ReserveBytes  uint64 `json:"reserve_bytes"`
	Disks         []Disk `json:"disks"`
}

// addSizes is a+b, or the largest number when the sum does not fit: a size that
// wraps around would look like a small one.
func addSizes(a, b uint64) uint64 {
	if a+b < a {
		return math.MaxUint64
	}
	return a + b
}

// Check returns what does not fit, one sentence per problem, empty when all of
// it fits or the host could not be measured.
func (h Host) Check(n Need) []string {
	return h.Assess(n).Problems
}

// Assess measures the same memory and disk capacity used by Check.
func (h Host) Assess(n Need) Assessment {
	out := Assessment{
		GuestMemoryMiB: n.MemMiB, AvailableMemoryKiB: h.MemAvailKiB,
		Filesystems: []Filesystem{}, Problems: []string{},
	}
	if n.MemMiB > 0 {
		out.QEMUOverheadMiB = QEMUOverheadMiB
	}
	if n.MemMiB > 0 && h.MemAvailKiB > 0 {
		want := addSizes(n.MemMiB, QEMUOverheadMiB)
		if want > h.MemAvailKiB/1024 {
			out.Problems = append(out.Problems, fmt.Sprintf("%s needs about %s of memory (%s for the guest and about %d MiB for QEMU), and the host has %s available",
				n.Who, Bytes(want<<20), Bytes(n.MemMiB<<20), QEMUOverheadMiB, Bytes(h.MemAvailKiB<<10)))
		}
	}
	groups := map[uint64]*Filesystem{}
	var order []uint64
	for _, disk := range n.Disks {
		if disk.Bytes == 0 {
			continue
		}
		var sp Space
		var measured bool
		if h.Space != nil {
			sp, measured = h.Space(disk.Dir)
		}
		if !measured {
			out.Filesystems = append(out.Filesystems, Filesystem{RequiredBytes: disk.Bytes, ReserveBytes: diskReserve, Disks: []Disk{disk}})
			continue
		}
		g := groups[sp.ID]
		if g == nil {
			g = &Filesystem{Measured: true, FreeBytes: sp.Free, ReserveBytes: diskReserve}
			groups[sp.ID] = g
			order = append(order, sp.ID)
		}
		g.RequiredBytes = addSizes(g.RequiredBytes, disk.Bytes)
		g.Disks = append(g.Disks, disk)
	}
	sort.Slice(order, func(i, j int) bool { return order[i] < order[j] })
	for _, id := range order {
		g := groups[id]
		out.Filesystems = append(out.Filesystems, *g)
		if addSizes(g.RequiredBytes, g.ReserveBytes) > g.FreeBytes {
			var parts []string
			for _, disk := range g.Disks {
				parts = append(parts, fmt.Sprintf("%s for %s", Bytes(disk.Bytes), disk.What))
			}
			out.Problems = append(out.Problems, fmt.Sprintf("%s needs %s on the disk that holds %s (%s), and %s is free",
				n.Who, Bytes(g.RequiredBytes), g.Disks[0].Dir, strings.Join(parts, ", "), Bytes(g.FreeBytes)))
		}
	}
	return out
}

// Bytes renders a size such as 2.0 GiB.
func Bytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
