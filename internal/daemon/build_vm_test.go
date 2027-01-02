package daemon

import (
	"errors"
	"strings"
	"testing"

	"scuro/internal/helperipc"
)

// The VM of an image build leaves the oldest release of its image that may
// start as it is. A restart would be a normal start, so it is refused.
func TestBuildVMKeepsTheOldestRelease(t *testing.T) {
	d, h := newLife(t)
	req := helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "debian", ExpectedManifest: "sha256:one", KeepMinRelease: true}
	refused(t, "a VM that stays saved", d.DoAs(1000, req))
	req.Forget = true
	for _, op := range []string{helperipc.OpCreate, helperipc.OpStartPlan, helperipc.OpStartSaved, helperipc.OpRestart, helperipc.OpApply} {
		other := req
		other.Op = op
		refused(t, op, d.DoAs(1000, other))
	}
	must(t, d.DoAs(1000, req))
	if !h.started.KeepMinRelease || h.started.ExpectedManifest != "sha256:one" {
		t.Fatalf("the helper got %+v", h.started)
	}
	r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpRestart, Name: "demo"})
	if !strings.Contains(r.Error, "can start only once") || len(h.vms) != 1 || h.next != 1 {
		t.Fatalf("restart: %q, running %v", r.Error, h.vms)
	}
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}))

	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "debian"}))
	if h.started.KeepMinRelease || h.started.ExpectedManifest != "" {
		t.Fatalf("a normal start has the fields of a build: %+v", h.started)
	}
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpRestart, Name: "demo"}))
}

// The definition of a build VM stays until something notices that the VM has
// stopped. Nobody can start it in the meantime, and the guest cannot either.
func TestBuildVMStartsOnce(t *testing.T) {
	d, h := newLife(t)
	first := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "debian", Forget: true, ExpectedManifest: "sha256:one", KeepMinRelease: true})).VMs[0]
	once := func(what string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "can start only once") {
			t.Errorf("%s: %v", what, err)
		}
	}
	once("a reboot in the guest", d.GuestRestart("demo", 1000, first.Instance))
	h.exit("demo")
	if _, ok := d.saved().Get("demo"); !ok {
		t.Fatal("no definition is left to test")
	}
	for _, req := range []helperipc.Request{
		{Op: helperipc.OpStartSaved, Name: "demo"},
		{Op: helperipc.OpStartSaved, Name: "demo", ExpectedInstance: first.Instance},
		{Op: helperipc.OpStartPlan, Name: "demo"},
	} {
		once(req.Op, errors.New(d.DoAs(1000, req).Error))
	}
	if h.next != 1 {
		t.Errorf("%d starts", h.next)
	}
}
