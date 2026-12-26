package daemon

import (
	"strings"
	"testing"
	"time"

	"scuro/internal/helperipc"
)

func TestNoAgentVMIsRegisteredWithoutChannel(t *testing.T) {
	d, _ := newLife(t)
	// The default policy asks for end-to-end encryption, which a guest without
	// an agent cannot have: the daemon must not treat that as a helper bug.
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "imported"}))
	v, ok := d.VMs.ByName("demo")
	if !ok || !v.NoAgent || v.Secure {
		t.Fatalf("registered %+v", v)
	}
	if v.Channel() != "none" {
		t.Errorf("channel %q", v.Channel())
	}
	vms := []helperipc.VMInfo{{Name: "demo", CID: v.CID, Instance: v.Instance, Started: time.Now().Add(-time.Hour).Unix(), NoAgent: true, State: helperipc.StateRunning}}
	asked := false
	d.Stats = func(string) (*helperipc.VMStats, error) { asked = true; return nil, nil }
	d.addHealth(vms, time.Now())
	if asked || vms[0].Health != "" {
		t.Errorf("a VM without an agent was asked for its health: %+v", vms[0])
	}
	d.VMs.annotate(vms, false)
	if vms[0].Channel != "none" {
		t.Errorf("ps shows channel %q", vms[0].Channel)
	}
}

func TestNoAgentStopPressesThePowerButton(t *testing.T) {
	d, h := newLife(t)
	d.Shutdown = func(string) error { t.Error("asked a guest agent that does not exist"); return nil }
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "imported"}))
	r := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}))
	if r.Log != "" || !h.did("powerdown demo") || h.did("stop demo") {
		t.Fatalf("log %q, ops %v", r.Log, h.ops)
	}
	if _, ok := d.VMs.ByName("demo"); ok {
		t.Error("still registered after a clean stop")
	}
}

func TestNoAgentStopForcedWhenButtonIgnored(t *testing.T) {
	d, h := newLife(t)
	h.ignorePower = true
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "imported"}))
	r := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo", Timeout: 1}))
	if !strings.Contains(r.Log, "ignore the power button") || !h.did("stop demo") {
		t.Fatalf("not forced: %q %v", r.Log, h.ops)
	}
	// -force never waits for the guest.
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStartSaved, Name: "demo"}))
	h.ops = nil
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo", Force: true}))
	if h.did("powerdown demo") || !h.did("stop demo") {
		t.Errorf("ops %v", h.ops)
	}
}

func TestPausedNoAgentVMIsResumedBeforeThePowerButton(t *testing.T) {
	d, h := newLife(t)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "imported"}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpPause, Name: "demo"}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}))
	if !h.did("resume demo") || !h.did("powerdown demo") {
		t.Errorf("ops %v", h.ops)
	}
}

func TestDiskOpsGoThroughWithTheCallersUID(t *testing.T) {
	d, _ := newLife(t)
	var got helperipc.Request
	d.Helper = helperFunc(func(req helperipc.Request) (*helperipc.Response, error) {
		got = req
		return &helperipc.Response{Disks: []helperipc.DiskInfo{{Name: "demo"}}}, nil
	})
	r := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpDisks, Owner: 0}))
	if got.Op != helperipc.OpDisks || got.Owner != 1000 || len(r.Disks) != 1 {
		t.Errorf("sent %+v", got)
	}
	// A named lookup is the caller's too, so the helper answers another
	// user's disk as absent.
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpDisks, Name: "demo", Owner: 0}))
	if got.Op != helperipc.OpDisks || got.Owner != 1000 || got.Name != "demo" {
		t.Errorf("sent %+v", got)
	}
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpDiskRemove, Name: "demo", Owner: 0}))
	if got.Op != helperipc.OpDiskRemove || got.Owner != 1000 || got.Name != "demo" {
		t.Errorf("sent %+v", got)
	}
}

type helperFunc func(helperipc.Request) (*helperipc.Response, error)

func (f helperFunc) Do(req helperipc.Request) (*helperipc.Response, error) { return f(req) }
