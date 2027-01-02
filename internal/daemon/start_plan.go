package daemon

import (
	"errors"
	"fmt"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

func (d *Daemon) startPlan(uid int, req helperipc.Request) helperipc.Response {
	fail := func(err error) helperipc.Response { return helperipc.Response{Error: err.Error()} }
	d.mu.Lock()
	hreq, err := d.startPlanRequest(uid, req)
	d.mu.Unlock()
	if err != nil {
		return fail(err)
	}
	resp, err := d.Helper.Do(hreq)
	if err != nil {
		return fail(err)
	}
	return *resp
}

// startPlanRequest snapshots the policy and its owner with the lifecycle lock held.
func (d *Daemon) startPlanRequest(uid int, req helperipc.Request) (helperipc.Request, error) {
	hreq := helperipc.Request{Op: helperipc.OpStartPlan, Owner: uid}
	if req.Name != "" {
		if req.Policy != "" || req.Image != "" || req.ReuseVault || req.ReuseDisk {
			return hreq, errors.New("a saved start plan takes only the VM name")
		}
		sv, ok := d.saved().Get(req.Name)
		if !ok {
			return hreq, d.notSaved(uid, req.Name, "")
		}
		if err := d.canManageSaved(uid, sv); err != nil {
			return hreq, err
		}
		if err := d.canManage(uid, req.Name); err != nil {
			return hreq, err
		}
		if req.ExpectedInstance != "" && sv.Instance != req.ExpectedInstance {
			return hreq, fmt.Errorf("%s has a different saved VM instance", req.Name)
		}
		if req.ExpectedDefinition != "" && sv.Definition != req.ExpectedDefinition {
			return hreq, fmt.Errorf("the saved VM %s was replaced by another definition", req.Name)
		}
		if err := sv.startsAgain(); err != nil {
			return hreq, err
		}
		hreq.Policy, hreq.Image, hreq.Owner = sv.Policy, sv.Image, sv.Owner
		return hreq, nil
	}
	if req.ExpectedInstance != "" || req.ExpectedDefinition != "" || !helperipc.ValidImageName(req.Image) {
		return hreq, errors.New("a start plan needs a policy and installed image name")
	}
	p, err := policy.Parse([]byte(req.Policy))
	if err != nil {
		return hreq, err
	}
	// The plan of a start from a policy is the plan of a new VM.
	if err := d.admitNewVM(uid, p, req); err != nil {
		return hreq, err
	}
	hreq.Policy, hreq.Image, hreq.Reattach = req.Policy, req.Image, reattachOf(req)
	hreq.RequireNewVault = p.Resources.VaultMiB > 0 && !req.ReuseVault
	return hreq, nil
}
