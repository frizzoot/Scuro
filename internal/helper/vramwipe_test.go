package helper

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/policy"
)

func TestVRAMWipeMode(t *testing.T) {
	for _, tc := range []struct {
		mode    string
		hostOff bool
		want    string
	}{
		{"", false, "first,exit"},
		{"", true, "off"},
		{policy.VRAMWipeOff, false, "off"},
		{policy.VRAMWipeRequired, true, "first,exit"},
	} {
		if got := vramWipeMode(tc.mode, tc.hostOff); got != tc.want {
			t.Errorf("%+v: got %q, want %q", tc, got, tc.want)
		}
	}
}

func TestDirtyMarks(t *testing.T) {
	d := dirtyMarks{dir: filepath.Join(t.TempDir(), "dirty")}
	addrs := []string{"0000:01:00.0", "0000:01:00.1"}
	if d.Any(addrs) {
		t.Fatal("fresh directory reports dirty")
	}
	if err := d.Set(addrs); err != nil {
		t.Fatal(err)
	}
	if !d.Any(addrs[:1]) || !d.Any(addrs[1:]) {
		t.Fatal("marks not set")
	}
	if got := d.List(); len(got) != 2 || got[0] != addrs[0] {
		t.Errorf("list: %v", got)
	}
	if !d.Any([]string{"../../etc/passwd"}) {
		t.Error("a bad address must count as dirty")
	}
	if err := d.Set([]string{"../x"}); err == nil {
		t.Error("bad address accepted")
	}
}

func TestWipeSupportError(t *testing.T) {
	nv, amd, intel := "0x10de", "0x1002", "0x8086"
	for _, c := range []struct {
		name    string
		mode    string
		hostOff bool
		vendors []string
		refused bool
	}{
		{"nvidia default", "", false, []string{nv, nv}, false},
		{"amd default", "", false, []string{amd, amd}, true},
		{"amd required", policy.VRAMWipeRequired, false, []string{amd}, true},
		{"amd required, host off", policy.VRAMWipeRequired, true, []string{amd}, true},
		{"amd opted out", policy.VRAMWipeOff, false, []string{amd, amd}, false},
		{"amd host off", "", true, []string{amd}, false},
		{"intel default", "", false, []string{intel}, true},
		{"mixed", "", false, []string{nv, amd}, true},
		{"unknown vendor", "", false, []string{"0xabcd"}, true},
		{"uppercase nvidia", "", false, []string{"0x10DE"}, false},
	} {
		err := wipeSupportError(c.mode, c.hostOff, c.vendors, []string{"0000:01:00.0", "0000:01:00.1"})
		if (err != nil) != c.refused {
			t.Errorf("%s: err = %v, refused should be %v", c.name, err, c.refused)
		}
	}
	err := wipeSupportError("", false, []string{"0x1002"}, []string{"0000:01:00.0"})
	if err == nil || !strings.Contains(err.Error(), "AMD") || !strings.Contains(err.Error(), "off_insecure") {
		t.Errorf("message should name the vendor and the way out: %v", err)
	}
}

func TestWipeRequiresOnePhysicalCard(t *testing.T) {
	devices := []string{"0000:01:00.0", "0000:02:00.0"}
	for _, mode := range []string{"", policy.VRAMWipeRequired} {
		if err := wipeSupportError(mode, false, []string{"0x10de", "0x10de"}, devices); err == nil {
			t.Fatalf("multiple physical GPUs accepted with wipe mode %q", mode)
		}
	}
	if err := wipeSupportError(policy.VRAMWipeOff, false, []string{"0x10de", "0x10de"}, devices); err != nil {
		t.Fatalf("explicit wipe opt-out refused: %v", err)
	}
}

func TestUIDGuardSurvivesFailedRelease(t *testing.T) {
	cfg := Config{UIDBase: 64000, CIDBase: 3, MaxVMs: 2, TrustCallerOwnedFiles: true}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	dir := filepath.Join(t.TempDir(), "uids")
	s := newServer(cfg, log, "")
	s.uidGuardDir = dir
	if err := s.loadUIDGuards(); err != nil {
		t.Fatal(err)
	}
	p := &policy.Policy{Name: "gpu"}
	p.GPU.Devices = []string{"0000:02:00.0"}
	r, err := s.reserve(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.guardUID(r); err != nil {
		t.Fatal(err)
	}
	s.finishReservation(r, nil, errors.New("reset failed"))
	if _, live := s.vms[p.Name]; live {
		t.Fatal("stopped VM still present")
	}

	restarted := newServer(cfg, log, "")
	restarted.uidGuardDir = dir
	if err := restarted.loadUIDGuards(); err != nil {
		t.Fatal(err)
	}
	if restarted.holds[p.GPU.Devices[0]] != "reset_or_rebind_failed" {
		t.Fatal("GPU hold reason lost on restart")
	}
	if restarted.gpus[p.GPU.Devices[0]] != p.Name {
		t.Fatal("GPU quarantine lost on restart")
	}
	next, err := restarted.reserve(&policy.Policy{Name: "cpu"})
	if err != nil || next.slot == r.slot {
		t.Fatalf("guarded UID reused: %v, %v", next, err)
	}
	if err := restarted.guardUID(next); err != nil {
		t.Fatal(err)
	}
	restarted.finishReservation(next, nil, nil)
	if _, err := os.Stat(restarted.uidGuardPath(next)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("successful cleanup retained its guard: %v", err)
	}
}
