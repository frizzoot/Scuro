package daemon

import (
	"strings"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/router"
)

// listHelper is a helper with these VMs.
type listHelper []helperipc.VMInfo

func (h listHelper) Do(helperipc.Request) (*helperipc.Response, error) {
	return &helperipc.Response{VMs: h}, nil
}

// The quote and what the host started must be of the same boot.
func TestAttestSaysWhatTheHostStarted(t *testing.T) {
	p, err := policy.Parse([]byte(strings.Replace(pol, `"network":{}`, `"network":{},"boot":{"kernel":"gpu"}`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	d, _ := newD()
	d.VMs.Add(&router.VM{Name: "demo", CID: 1000, Instance: "one", Policy: p})
	quoted := 0
	d.Attest = func(name, instance string) (*helperipc.Attestation, error) {
		if name != "demo" || instance != "one" {
			t.Errorf("asked %s for a quote of %s", name, instance)
		}
		quoted++
		return &helperipc.Attestation{Verified: true}, nil
	}

	booted := helperipc.VMInfo{Name: "demo", CID: 1000, Instance: "one", Image: "base", Manifest: "sha256:aa", KernelSHA256: "bb"}
	d.Helper = listHelper{{Name: "other", Image: "wrong"}, booted}
	r := d.Do(helperipc.Request{Op: helperipc.OpAttest, Name: "demo"})
	if r.Error != "" || r.Attest == nil {
		t.Fatalf("%+v", r)
	}
	if a := r.Attest; !a.Verified || a.Instance != "one" || a.Image != "base" || a.Manifest != "sha256:aa" || a.KernelSHA256 != "bb" || a.KernelKind != "gpu" || a.Policy != p.Hash() {
		t.Errorf("the reply is %+v", a)
	}

	booted.Instance = "two"
	for name, h := range map[string]listHelper{"restarted": {booted}, "stopped": nil} {
		d.Helper = h
		if r := d.Do(helperipc.Request{Op: helperipc.OpAttest, Name: "demo"}); r.Error == "" || r.Attest != nil {
			t.Errorf("a VM that %s: %+v", name, r)
		}
	}
	if quoted != 1 {
		t.Errorf("%d quotes", quoted)
	}
}
