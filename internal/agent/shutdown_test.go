package agent

import (
	"sync"
	"syscall"
	"testing"
	"time"
)

type sigLog struct {
	mu  sync.Mutex
	got []syscall.Signal
}

func (l *sigLog) kill(pid int, sig syscall.Signal) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.got = append(l.got, sig)
	return nil
}

func (l *sigLog) signals() []syscall.Signal {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]syscall.Signal(nil), l.got...)
}

func TestShutdownAfterStart(t *testing.T) {
	l := &sigLog{}
	s := &shutdownState{kill: l.kill, grace: 20 * time.Millisecond}
	if !s.started(42) {
		t.Fatal("no stop was requested")
	}
	s.request()
	s.request() // idempotent
	time.Sleep(100 * time.Millisecond)
	got := l.signals()
	if len(got) != 2 || got[0] != syscall.SIGTERM || got[1] != syscall.SIGKILL {
		t.Fatalf("signals: %v", got)
	}
}

func TestShutdownBeforeStart(t *testing.T) {
	l := &sigLog{}
	s := &shutdownState{kill: l.kill, grace: time.Hour}
	s.request()
	if !s.pending() {
		t.Fatal("not pending")
	}
	if len(l.signals()) != 0 {
		t.Fatal("signalled with no workload")
	}
	// Requested while the workload was starting: it is stopped at once.
	if s.started(42) {
		t.Fatal("started reported no stop")
	}
	if got := l.signals(); len(got) != 1 || got[0] != syscall.SIGTERM {
		t.Fatalf("signals: %v", got)
	}
}
