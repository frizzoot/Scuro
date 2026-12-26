package fit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fake(memKiB uint64, free map[string]Space) Host {
	return Host{MemAvailKiB: memKiB, Space: func(dir string) (Space, bool) { s, ok := free[dir]; return s, ok }}
}

func TestMemoryThatDoesNotFitIsNamed(t *testing.T) {
	h := fake(1<<20, nil) // 1 GiB available
	got := h.Check(Need{Who: "VM web", MemMiB: 2048})
	if len(got) != 1 || !strings.Contains(got[0], "VM web needs about 2.2 GiB") || !strings.Contains(got[0], "1.0 GiB available") {
		t.Fatalf("got %q", got)
	}
	if got := h.Check(Need{Who: "VM web", MemMiB: 512}); len(got) != 0 {
		t.Fatalf("512 MiB should fit: %q", got)
	}
}

func TestUnknownHostApprovesEverything(t *testing.T) {
	if got := (Host{}).Check(Need{Who: "x", MemMiB: 1 << 20, Disks: []Disk{{Dir: "/x", Bytes: 1 << 50}}}); len(got) != 0 {
		t.Fatalf("a host that could not be measured refused: %q", got)
	}
}

func TestDisksOnOneFileSystemAreCountedTogether(t *testing.T) {
	h := fake(0, map[string]Space{
		"/state": {Free: 10 << 30, ID: 1},
		"/vault": {Free: 10 << 30, ID: 1},
		"/other": {Free: 1 << 30, ID: 2},
	})
	// 6 GiB + 6 GiB does not fit the 10 GiB they share, though each would alone.
	got := h.Check(Need{Who: "VM db", Disks: []Disk{{"/state", 6 << 30, "the scratch disk"}, {"/vault", 6 << 30, "the vault"}}})
	if len(got) != 1 || !strings.Contains(got[0], "12.0 GiB") || !strings.Contains(got[0], "scratch disk") || !strings.Contains(got[0], "vault") {
		t.Fatalf("got %q", got)
	}
	// Separate file systems are checked separately.
	got = h.Check(Need{Who: "the import", Disks: []Disk{{"/state", 6 << 30, "a"}, {"/other", 2 << 30, "b"}}})
	if len(got) != 1 || !strings.Contains(got[0], "/other") {
		t.Fatalf("got %q", got)
	}
}

func TestCurrentReadsThisHost(t *testing.T) {
	h := Current()
	if sp, ok := h.Space(filepath.Join(t.TempDir(), "not", "yet", "made")); !ok || sp.Free == 0 {
		t.Fatalf("space of a path that does not exist yet: %+v %v", sp, ok)
	}
	if b, _ := os.ReadFile("/proc/meminfo"); len(b) > 0 && h.MemAvailKiB == 0 {
		t.Fatal("MemAvailable was not read")
	}
}

func TestSizesThatOverflowDoNotFit(t *testing.T) {
	h := Host{MemAvailKiB: 1 << 20, Space: func(string) (Space, bool) { return Space{Free: 1 << 40, ID: 1}, true }}
	for name, n := range map[string]Need{
		"memory":    {Who: "web", MemMiB: 1 << 54},
		"overhead":  {Who: "web", MemMiB: 1<<64 - 1},
		"two disks": {Who: "web", Disks: []Disk{{Dir: "/a", Bytes: 1 << 63, What: "a"}, {Dir: "/b", Bytes: 1 << 63, What: "b"}}},
		"reserve":   {Who: "web", Disks: []Disk{{Dir: "/a", Bytes: 1<<64 - 1, What: "a"}}},
	} {
		if len(h.Check(n)) == 0 {
			t.Errorf("%s: a size that no host has fits", name)
		}
	}
}
