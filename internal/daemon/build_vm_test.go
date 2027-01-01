package daemon

import (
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
	started := h.started
	r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpRestart, Name: "demo"})
	if !strings.Contains(r.Error, "runs an image build and cannot restart") || h.started.Policy != started.Policy || len(h.vms) != 1 {
		t.Fatalf("restart: %q, running %v", r.Error, h.vms)
	}
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}))

	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "debian"}))
	if h.started.KeepMinRelease || h.started.ExpectedManifest != "" {
		t.Fatalf("a normal start has the fields of a build: %+v", h.started)
	}
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpRestart, Name: "demo"}))
}
