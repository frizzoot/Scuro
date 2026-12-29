package daemon

import (
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"scuro/internal/helperipc"
)

func TestOpListSkipHealth(t *testing.T) {
	d, h := newD()
	h.running["demo"] = 1000
	var calls atomic.Int32
	d.Stats = func(string) (*helperipc.VMStats, error) {
		calls.Add(1)
		return &helperipc.VMStats{}, nil
	}

	resp := d.Do(helperipc.Request{Op: helperipc.OpList, SkipHealth: true})
	if resp.Error != "" {
		t.Fatalf("OpList SkipHealth: %s", resp.Error)
	}
	if calls.Load() != 0 {
		t.Fatalf("expected 0 Stats calls with SkipHealth, got %d", calls.Load())
	}

	resp = d.Do(helperipc.Request{Op: helperipc.OpList})
	if resp.Error != "" {
		t.Fatalf("OpList default: %s", resp.Error)
	}
	if calls.Load() != 1 {
		t.Fatalf("expected 1 Stats call without SkipHealth, got %d", calls.Load())
	}

	bad := d.Do(helperipc.Request{Op: helperipc.OpImages, SkipHealth: true})
	if !strings.Contains(bad.Error, "unexpected control fields") {
		t.Fatalf("expected SkipHealth rejection on non-OpList, got %q", bad.Error)
	}
}

type blockingStartHelper struct {
	mu       sync.Mutex
	running  map[string]uint32
	started  chan struct{}
	unblock  chan struct{}
	listDone chan struct{}
}

func (b *blockingStartHelper) Do(req helperipc.Request) (*helperipc.Response, error) {
	switch req.Op {
	case helperipc.OpStart:
		close(b.started)
		<-b.unblock
		b.mu.Lock()
		b.running["demo"] = 1001
		b.mu.Unlock()
		return &helperipc.Response{VMs: []helperipc.VMInfo{{Name: "demo", CID: 1001, EndToEnd: helperipc.EndToEndOn}}}, nil
	case helperipc.OpList:
		b.mu.Lock()
		var out []helperipc.VMInfo
		for n, c := range b.running {
			out = append(out, helperipc.VMInfo{Name: n, CID: c})
		}
		b.mu.Unlock()
		return &helperipc.Response{VMs: out}, nil
	}
	return &helperipc.Response{}, nil
}

func TestOpListDoesNotBlockBehindOpStart(t *testing.T) {
	h := &blockingStartHelper{
		running: map[string]uint32{},
		started: make(chan struct{}),
		unblock: make(chan struct{}),
	}
	d := &Daemon{
		Helper: h,
		VMs:    NewRegistry(),
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	startRes := make(chan helperipc.Response, 1)
	go func() {
		startRes <- d.Do(helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"})
	}()
	<-h.started

	listRes := make(chan helperipc.Response, 1)
	go func() {
		listRes <- d.Do(helperipc.Request{Op: helperipc.OpList, SkipHealth: true})
	}()
	select {
	case r := <-listRes:
		if r.Error != "" {
			t.Fatalf("OpList failed during OpStart: %s", r.Error)
		}
	case <-time.After(time.Second):
		close(h.unblock)
		t.Fatal("OpList blocked behind slow OpStart")
	}

	close(h.unblock)
	if r := <-startRes; r.Error != "" {
		t.Fatalf("OpStart failed: %s", r.Error)
	}
	if _, ok := d.VMs.ByName("demo"); !ok {
		t.Fatal("newly started VM missing from registry")
	}
}
