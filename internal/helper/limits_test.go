package helper

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
	"scuro/internal/limits"
	"scuro/internal/policy"
)

func limitedServer(t *testing.T, l limits.Limits) *Server {
	t.Helper()
	s := testServer(t)
	s.cfg.MaxVMs, s.slots = 4, make([]bool, 4)
	s.cfg.LimitsFile = filepath.Join(t.TempDir(), "limits.json")
	setLimits(t, s, string(l.JSON()))
	return s
}

func setLimits(t *testing.T, s *Server, text string) {
	t.Helper()
	if err := os.WriteFile(s.cfg.LimitsFile, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func named(t *testing.T, name string) *policy.Policy {
	t.Helper()
	p, err := policy.Parse([]byte(strings.Replace(cpuPolicy, `"demo"`, `"`+name+`"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLimitsCountRunningAndPausedVMs(t *testing.T) {
	s := limitedServer(t, limits.Limits{VCPUs: 2})
	a, err := s.reserve(named(t, "a"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.reserve(named(t, "b"))
	if err != nil {
		t.Fatal(err)
	}
	b.info.State = helperipc.StatePaused
	if _, err := s.reserve(named(t, "c")); err == nil || !strings.Contains(err.Error(), "VM c needs 1 vCPU, and this host allows 2") {
		t.Fatalf("a third vCPU: %v", err)
	}
	if len(s.vms) != 2 || s.slots[2] {
		t.Fatal("the refused start kept a reservation")
	}
	r := s.Do(helperipc.Request{Op: helperipc.OpLimits})
	if r.Error != "" || r.Limits == nil || *r.Limits != (helperipc.HostLimits{VCPULimit: 2, VCPUsAllocated: 2, MemoryMiBAllocated: 128, VMs: 2}) {
		t.Fatalf("%+v", r)
	}
	// The end of a VM, also of a start that failed, gives its part back.
	s.releaseReservation(a, true, true)
	if _, err := s.reserve(named(t, "c")); err != nil {
		t.Fatal(err)
	}
}

// A change counts from the next start on and never ends a VM.
func TestLimitsChangeWithoutARestart(t *testing.T) {
	s := limitedServer(t, limits.Limits{})
	for _, name := range []string{"a", "b"} {
		if _, err := s.reserve(named(t, name)); err != nil {
			t.Fatal(err)
		}
	}
	setLimits(t, s, string(limits.Limits{MemoryMiB: 64}.JSON()))
	if _, err := s.reserve(named(t, "c")); err == nil || !strings.Contains(err.Error(), "64.0 MiB of guest memory") || len(s.vms) != 2 {
		t.Fatalf("%v, %d VMs", err, len(s.vms))
	}
	writeImage(t, s.cfg.ImagesDir, goodManifest)
	s.cfg.ImageKeysDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(s.cfg.ImageKeysDir, "test.pub"), imagesig.MarshalPublic(testKey.pub), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"{", "null", `{"vcpus":null,"memory_mib":0}`, `{"vcpus":4,"vcpus":0,"memory_mib":0}`, "{}" + strings.Repeat(" ", 4094) + "x"} {
		setLimits(t, s, bad)
		if _, err := s.reserve(named(t, "c")); err == nil || !strings.Contains(err.Error(), "no VM can start") {
			t.Fatalf("a damaged file: %v", err)
		}
		if r := s.Do(helperipc.Request{Op: helperipc.OpStartPlan, Policy: cpuPolicy, Image: "base", Owner: 1000}); !strings.Contains(r.Error, "no VM can start") {
			t.Fatalf("the plan with a damaged file: %+v", r)
		}
	}
	if r := s.Do(helperipc.Request{Op: helperipc.OpLimits}); r.Error == "" || r.Limits != nil {
		t.Fatalf("a damaged file: %+v", r)
	}
	if err := os.Remove(s.cfg.LimitsFile); err != nil {
		t.Fatal(err)
	}
	if _, err := s.reserve(named(t, "c")); err != nil {
		t.Fatal(err)
	}
}

func TestLimitsStopAStartBeforeTheImageIsRead(t *testing.T) {
	s := limitedServer(t, limits.Limits{MemoryMiB: 32})
	r := s.Do(helperipc.Request{Op: helperipc.OpStart, Policy: cpuPolicy, Image: "missing"})
	if !strings.Contains(r.Error, "over the limits of this host") {
		t.Fatalf("%q", r.Error)
	}
}
