package daemon

import (
	"testing"

	"scuro/internal/helperipc"
)

// A pause or resume that names an instance acts on that boot only, and only
// for the VM's owner.
func TestPauseBoundToTheInstance(t *testing.T) {
	d, h := newLife(t)
	run := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}))
	old := run.VMs[0].Instance
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}))
	now := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStartSaved, Name: "demo"})).VMs[0].Instance
	if old == now {
		t.Fatal("the restart kept the instance")
	}
	state := func() string { return h.vms["demo"].State }
	refused(t, "pause of an earlier boot", d.DoAs(1000, helperipc.Request{Op: helperipc.OpPause, Name: "demo", ExpectedInstance: old}))
	if state() != helperipc.StateRunning {
		t.Fatalf("state %q", state())
	}
	refused(t, "pause by another user", d.DoAs(1001, helperipc.Request{Op: helperipc.OpPause, Name: "demo", ExpectedInstance: now}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpPause, Name: "demo", ExpectedInstance: now}))
	refused(t, "resume of an earlier boot", d.DoAs(1000, helperipc.Request{Op: helperipc.OpResume, Name: "demo", ExpectedInstance: old}))
	if state() != helperipc.StatePaused {
		t.Fatalf("state %q", state())
	}
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpResume, Name: "demo", ExpectedInstance: now}))
}

// The daemon passes the disk ID of a removal to the helper, and refuses it
// on any other request.
func TestDiskIDReachesTheHelper(t *testing.T) {
	d, _ := newLife(t)
	var got helperipc.Request
	d.Helper = helperFunc(func(req helperipc.Request) (*helperipc.Response, error) {
		got = req
		return &helperipc.Response{}, nil
	})
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpDiskRemove, Name: "demo", ExpectedDiskID: "DiskOne"}))
	if got.ExpectedDiskID != "DiskOne" || got.Owner != 1000 {
		t.Errorf("sent %+v", got)
	}
	for _, op := range []string{helperipc.OpVaultRemove, helperipc.OpDisks, helperipc.OpRemove} {
		refused(t, op+" with a disk ID", d.DoAs(1000, helperipc.Request{Op: op, Name: "demo", ExpectedDiskID: "DiskOne"}))
	}
}

// The daemon passes the manifest digest of an image removal to the helper,
// and refuses it on any other request.
func TestManifestReachesTheHelper(t *testing.T) {
	d, _ := newLife(t)
	var got helperipc.Request
	d.Helper = helperFunc(func(req helperipc.Request) (*helperipc.Response, error) {
		got = req
		return &helperipc.Response{}, nil
	})
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpImageRemove, Name: "spare", ExpectedManifest: "sha256:one"}))
	if got.Op != helperipc.OpImageRemove || got.Name != "spare" || got.ExpectedManifest != "sha256:one" {
		t.Errorf("sent %+v", got)
	}
	for _, op := range []string{helperipc.OpImages, helperipc.OpDiskRemove, helperipc.OpRemove} {
		refused(t, op+" with a manifest digest", d.DoAs(1000, helperipc.Request{Op: op, Name: "spare", ExpectedManifest: "sha256:one"}))
	}
}
