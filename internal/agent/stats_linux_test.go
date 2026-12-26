//go:build linux

package agent

import (
	"testing"
	"time"
)

func TestParseCPUStat(t *testing.T) {
	busy, total, err := parseCPUStat([]byte("cpu  100 0 50 800 40 5 5 0 0 0\ncpu0 1 1 1 1 1 1 1 1\n"))
	if err != nil || total != 1000 || busy != 160 {
		t.Fatalf("busy=%d total=%d err=%v", busy, total, err)
	}
	if _, _, err := parseCPUStat([]byte("intr 1\n")); err == nil {
		t.Fatal("no cpu line accepted")
	}
}

func TestParseMeminfo(t *testing.T) {
	total, used, err := parseMeminfo([]byte("MemTotal:  2097152 kB\nMemFree: 1 kB\nMemAvailable:  1048576 kB\n"))
	if err != nil || total != 2048 || used != 1024 {
		t.Fatalf("total=%d used=%d err=%v", total, used, err)
	}
	if _, _, err := parseMeminfo([]byte("MemTotal: 10 kB\n")); err == nil {
		t.Fatal("missing MemAvailable accepted")
	}
}

func TestCPUSamplerWindow(t *testing.T) {
	s := &cpuSampler{}
	t0 := time.Unix(1000, 0)
	if got := s.percent(t0, 50, 100); got != 50 {
		t.Fatalf("first = %d, want average since boot 50", got)
	}
	// Too soon: keep the old figure.
	if got := s.percent(t0.Add(100*time.Millisecond), 100, 110); got != 50 {
		t.Fatalf("fast repeat = %d", got)
	}
	if got := s.percent(t0.Add(2*time.Second), 90, 200); got != 40 {
		t.Fatalf("second = %d, want 40", got)
	}
}

func TestDiskUseNotMounted(t *testing.T) {
	if total, used := diskUse("/nonexistent-dir"); total != 0 || used != 0 {
		t.Fatalf("got %d/%d for a missing dir", total, used)
	}
}
