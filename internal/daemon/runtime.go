package daemon

import (
	"encoding/json"
	"errors"
	"fmt"

	"scuro/internal/chansec"
	"scuro/internal/helperipc"
	"scuro/internal/router"
)

func sameRuntimeVM(a, b helperipc.VMInfo) bool {
	return a.Name == b.Name && a.Instance != "" && a.Instance == b.Instance && a.CID == b.CID && a.PID > 0 && a.PID == b.PID &&
		a.Image == b.Image && a.OwnerUID != nil && b.OwnerUID != nil && *a.OwnerUID == *b.OwnerUID &&
		a.NoAgent == b.NoAgent && a.EndToEnd == b.EndToEnd && a.PreviousBoot == b.PreviousBoot
}

func (d *Daemon) bindRuntime(v *router.VM, info helperipc.VMInfo, forget bool) {
	v.Instance = info.Instance
	v.HasTPM = info.TPM != ""
	v.PreviousBoot = info.PreviousBoot
	trust := ""
	if v.Secure && d.ID != nil {
		trust = chansec.EncodePin(d.ID.Public)
	}
	v.ConfigureRuntime(forget, d.NoInspect, func(data []byte) error {
		r, err := d.Helper.Do(helperipc.Request{Op: helperipc.OpRuntimeSave, Name: v.Name, ExpectedInstance: info.Instance, TrustKey: trust, Runtime: data})
		if err != nil {
			return err
		}
		if r == nil {
			return errors.New("the helper did not confirm that it saved the record of the running VM")
		}
		if r.Error != "" {
			return errors.New(r.Error)
		}
		if len(r.VMs) != 1 || !sameRuntimeVM(info, r.VMs[0]) {
			return errors.New("another VM started while the record of this VM was saved")
		}
		return nil
	})
}

// RestoreRunning runs once before either router listener or the CLI serves.
// A successful helper list is mandatory; per-VM uncertainty keeps that VM
// unroutable, without stopping it or permitting a new enrollment key.
func (d *Daemon) RestoreRunning() error {
	if !d.RecoverRuntime {
		return nil
	}
	if d.Controls == nil || d.Controls.dir == "" {
		return errors.New("the daemon needs a state directory to reconnect the network of running VMs")
	}
	r, err := d.Helper.Do(helperipc.Request{Op: helperipc.OpList})
	if err != nil {
		return err
	}
	if r == nil {
		return errors.New("the helper did not list the running VMs")
	}
	if r.Error != "" {
		return errors.New(r.Error)
	}
	d.recoveryProblems = map[string]string{}
	seenNames := map[string]bool{}
	seenCIDs := map[uint32]bool{}
	for _, info := range r.VMs {
		if seenNames[info.Name] || seenCIDs[info.CID] {
			return errors.New("the list of running VMs from the helper has a name or CID twice")
		}
		seenNames[info.Name] = true
		seenCIDs[info.CID] = true
	}
	for _, info := range r.VMs {
		if err := d.restoreOne(info); err != nil {
			d.recoveryProblems[info.Instance] = "The VM runs, but without a network: " + err.Error()
			d.Log.Error("could not reconnect the network of a running VM; the VM keeps running", "name", info.Name, "instance", info.Instance, "err", err)
		}
	}
	return nil
}

func (d *Daemon) restoreOne(info helperipc.VMInfo) error {
	if info.Instance == "" || info.PID <= 0 || info.CID < 3 || info.OwnerUID == nil || *info.OwnerUID < 0 {
		return errors.New("the helper did not confirm the running VM and its owner")
	}
	r, err := d.Helper.Do(helperipc.Request{Op: helperipc.OpRuntimeLoad, Name: info.Name, ExpectedInstance: info.Instance})
	if err != nil {
		return err
	}
	if r == nil {
		return errors.New("the helper has no record of this running VM")
	}
	if r.Error != "" {
		return errors.New(r.Error)
	}
	if len(r.VMs) != 1 || !sameRuntimeVM(info, r.VMs[0]) {
		return errors.New("another VM started during the reconnection")
	}
	v, forget, noInspect, err := router.RestoreRuntime(info, r.Runtime)
	if err != nil {
		return err
	}
	secure, err := d.secureFor(v.Pol())
	if err != nil {
		return err
	}
	secure = secure && !info.NoAgent
	trust := ""
	if secure && d.ID != nil {
		trust = chansec.EncodePin(d.ID.Public)
	}
	if v.Secure != secure || r.RuntimeTrust != trust || noInspect != d.NoInspect {
		return errors.New("the VM was started with other protection settings than this daemon uses")
	}
	if !info.NoAgent && v.EndToEnd != v.Pol().Network.EndToEndOn() {
		return errors.New("the end-to-end encryption in the saved policy is not the one that the VM runs with")
	}
	d.bindRuntime(v, info, forget)
	d.VMs.Add(v)
	// The saved policy of the same owner stays the rules for the next start.
	// The live rules may differ from it on purpose (an apply that carried a
	// saved copy) or after a failed save; a daemon restart never turns a
	// live-only change into a saved one. Only a VM without a saved
	// definition of the same owner takes the live rules as its saved policy.
	text, _ := json.Marshal(v.Pol())
	var keys []string
	keepMinRelease := false
	if sv, ok := d.saved().Get(info.Name); ok && sv.Owner == v.Owner {
		keys, keepMinRelease = sv.LoginKeys, sv.KeepMinRelease
		text = []byte(sv.Policy)
	}
	if err := d.saved().Put(SavedVM{Name: info.Name, Image: info.Image, Owner: v.Owner, Policy: string(text), Forget: forget, KeepMinRelease: keepMinRelease, Instance: info.Instance, LoginKeys: keys}); err != nil {
		d.Log.Warn("could not save the definition of a running VM for its next start", "name", info.Name, "err", err)
	}
	d.Log.Info("VM reconnected", "name", info.Name, "instance", info.Instance, "owner_uid", v.Owner, "budget_unknown", v.BudgetUncertain())
	return nil
}

func (d *Daemon) annotateRecovery(rows []helperipc.VMInfo) {
	for i := range rows {
		v := &rows[i]
		if v.OwnerUID != nil && *v.OwnerUID >= 0 {
			v.Owner = ownerName(*v.OwnerUID)
		}
		if why := d.recoveryProblems[v.Instance]; why != "" {
			v.Recovery = why
			continue
		}
		if live, ok := d.VMs.ByName(v.Name); ok && live.Instance == v.Instance && live.CID == v.CID && live.Recovered() {
			v.Recovery = "The network was reconnected after a restart of the daemon"
			if live.BudgetUncertain() {
				v.Recovery += ". The used byte budget is unknown, so limited traffic is blocked"
			}
		}
	}
}

func runtimeStartError(name string, err error) helperipc.Response {
	return helperipc.Response{Error: fmt.Sprintf("%s is running, but has no network: %v. Check it with scuro ps -a and sudo journalctl -u scuro", name, err)}
}
