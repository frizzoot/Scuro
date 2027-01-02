package daemon

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"

	"scuro/internal/helperipc"
)

func controlScope(uid int, all bool) int {
	if all {
		return controlHost
	}
	return uid
}
func controlShape(req helperipc.Request) bool {
	want := helperipc.Request{Op: req.Op, All: req.All, ControlAction: req.ControlAction}
	if req.Op == helperipc.OpControl && !req.All && (req.ControlAction == helperipc.ControlNetworkBlock || req.ControlAction == helperipc.ControlNetworkRestore) {
		want.Name = req.Name
		if req.Name != "" {
			want.ExpectedInstance = req.ExpectedInstance
		}
	}
	return reflect.DeepEqual(req, want)
}
func (d *Daemon) controlList() ([]helperipc.VMInfo, error) {
	r, err := d.Helper.Do(helperipc.Request{Op: helperipc.OpList})
	if err != nil {
		return nil, err
	}
	if r.Error != "" {
		return nil, errors.New(r.Error)
	}
	return r.VMs, nil
}
func (d *Daemon) controlOwner(v helperipc.VMInfo, s controlState) (int, bool) {
	if v.OwnerUID != nil && *v.OwnerUID >= 0 {
		return *v.OwnerUID, true
	}
	return 0, false
}
func (d *Daemon) controlStatus(uid int, all bool) helperipc.Response {
	s, problem := d.Controls.snapshot()
	k := controlScope(uid, all)
	h, g := s.Holds[k], s.Holds[controlHost]
	st := &helperipc.ControlStatus{All: all, Network: h.Network, VMs: h.VMs, Releasing: h.Releasing, HostNetwork: g.Network, HostVMs: g.VMs, Durable: d.Controls != nil && d.Controls.dir != "", Problem: problem, TrafficBlocked: d.Controls.TrafficBlocked(uid)}
	live, err := d.controlList()
	if err != nil {
		st.Problem = strings.TrimSpace(st.Problem + " Cannot read the running VMs: " + err.Error())
		return helperipc.Response{Control: st}
	}
	for _, v := range live {
		owner, known := d.controlOwner(v, s)
		if !known {
			st.Unknown++
		}
		if !all && (!known || owner != uid) {
			continue
		}
		t, managed := s.Targets[v.Instance]
		cv := helperipc.ControlVM{Name: v.Name, State: v.State, GPU: len(v.GPUs) > 0, Managed: managed, Resumes: managed && t.Resume, Problem: t.Problem}
		if b, blocked := s.Blocks[v.Instance]; blocked {
			cv.NetworkBlocked, cv.NetworkByRoot = true, b.Root
		}
		if v.Instance == "" {
			cv.Problem = "The installed scuro-helper is too old for the network block and VM pause. Update Scuro"
		}
		st.VM = append(st.VM, cv)
	}
	sort.Slice(st.VM, func(i, j int) bool { return st.VM[i].Name < st.VM[j].Name })
	return helperipc.Response{Control: st}
}
func (d *Daemon) controlRequest(uid int, req helperipc.Request) helperipc.Response {
	fail := func(err error) helperipc.Response {
		r := d.controlStatus(uid, req.All)
		r.Error = err.Error()
		return r
	}
	if !controlShape(req) {
		return helperipc.Response{Error: "unexpected control fields"}
	}
	if req.All && uid != 0 {
		return helperipc.Response{Error: "only root may control the whole host (--all)"}
	}
	if req.Op == helperipc.OpControlStatus {
		if req.ControlAction != "" {
			return helperipc.Response{Error: "status does not take an action"}
		}
		return d.controlStatus(uid, req.All)
	}
	switch req.ControlAction {
	case helperipc.ControlNetworkBlock, helperipc.ControlNetworkRestore, helperipc.ControlVMsPause, helperipc.ControlVMsResume:
	default:
		return helperipc.Response{Error: "unknown control action"}
	}
	d.controlMu.Lock()
	defer d.controlMu.Unlock()
	if err := d.Controls.changeable(); err != nil {
		return fail(err)
	}
	if req.Name != "" {
		return d.controlOneNetwork(uid, req)
	}
	k := controlScope(uid, req.All)
	s, _ := d.Controls.snapshot()
	h := s.Holds[k]
	switch req.ControlAction {
	case helperipc.ControlNetworkBlock, helperipc.ControlNetworkRestore:
		block := req.ControlAction == helperipc.ControlNetworkBlock
		h.Network = block
		s.Holds[k] = h
		err := d.Controls.save(s, block)
		if d.CutTraffic != nil {
			d.CutTraffic()
		}
		if err != nil {
			return fail(err)
		}
	case helperipc.ControlVMsPause:
		h.VMs = true
		h.Releasing = false
		s.Holds[k] = h
		// Close network admission first, even while waiting for an in-flight start.
		err := d.Controls.save(s, true)
		if d.CutTraffic != nil {
			d.CutTraffic()
		}
		if err != nil {
			return fail(err)
		}
		d.mu.Lock()
		live, listErr := d.controlList()
		if listErr == nil {
			for _, v := range live {
				owner, known := d.controlOwner(v, s)
				if !req.All && (!known || owner != uid) {
					continue
				}
				if v.Instance == "" {
					listErr = fmt.Errorf("%s: the installed scuro-helper is too old for the network block and VM pause. Update Scuro", v.Name)
					continue
				}
				if _, exists := s.Targets[v.Instance]; !exists {
					s.Targets[v.Instance] = controlTarget{Name: v.Name, Instance: v.Instance, Owner: owner, OwnerKnown: known, Resume: v.State != helperipc.StatePaused}
				}
			}
		}
		err = d.Controls.save(s, true)
		d.mu.Unlock()
		if err != nil {
			return fail(err)
		}
		opErr := d.controlVMAction(&s, k, true)
		if err = d.Controls.save(s, true); err != nil {
			return fail(err)
		}
		if listErr != nil {
			return fail(listErr)
		}
		if opErr != nil {
			return fail(opErr)
		}
	case helperipc.ControlVMsResume:
		if !h.VMs {
			return d.controlStatus(uid, req.All)
		}
		h.Releasing = true
		s.Holds[k] = h
		if err := d.Controls.save(s, true); err != nil {
			return fail(err)
		}
		if err := d.controlVMAction(&s, k, false); err != nil {
			if e := d.Controls.save(s, true); e != nil {
				return fail(e)
			}
			return fail(err)
		}
		h.VMs = false
		h.Releasing = false
		s.Holds[k] = h
		if err := d.Controls.save(s, false); err != nil {
			return fail(err)
		}
	}
	d.Log.Info("network block or VM pause changed", "action", req.ControlAction, "all", req.All, "by_uid", uid)
	return d.controlStatus(uid, req.All)
}

// controlOneNetwork blocks or restores the network of one running VM. The block
// belongs to the boot that runs now and ends with it. Call with d.controlMu held.
func (d *Daemon) controlOneNetwork(uid int, req helperipc.Request) helperipc.Response {
	fail := func(err error) helperipc.Response { return helperipc.Response{Error: err.Error()} }
	live, err := d.controlList()
	if err != nil {
		return fail(fmt.Errorf("the running VMs cannot be read. Nothing was changed: %w", err))
	}
	i := slices.IndexFunc(live, func(v helperipc.VMInfo) bool { return v.Name == req.Name })
	if i < 0 {
		return fail(fmt.Errorf("%s is not running. A network block is only for a running VM and ends when the VM stops", req.Name))
	}
	v := live[i]
	s, _ := d.Controls.snapshot()
	owner, known := d.controlOwner(v, s)
	switch {
	case uid != 0 && (!known || owner != uid):
		return fail(fmt.Errorf("%s belongs to another user. Nothing was changed", req.Name))
	case v.Instance == "":
		return fail(errors.New("the helper is too old for the network block of one VM. Nothing was changed"))
	case req.ExpectedInstance != "" && req.ExpectedInstance != v.Instance:
		return fail(fmt.Errorf("%s restarted or was replaced since instance %s. Nothing was changed", req.Name, req.ExpectedInstance))
	}
	s.pruneBlocks(live)
	block := req.ControlAction == helperipc.ControlNetworkBlock
	old := s.Blocks[v.Instance]
	if block {
		s.Blocks[v.Instance] = controlBlock{Name: v.Name, Instance: v.Instance, Root: old.Root || uid == 0}
	} else {
		if old.Root && uid != 0 {
			return d.oneControlStatus(owner, v.Name, fmt.Errorf("root blocked the network of %s. Only root can restore it", v.Name))
		}
		delete(s.Blocks, v.Instance)
	}
	err = d.Controls.save(s, block)
	if d.CutTraffic != nil {
		d.CutTraffic()
	}
	if err == nil && block {
		err = d.endGuestReboot(v)
	}
	if err == nil {
		d.Log.Info("network control of a VM changed", "action", req.ControlAction, "name", v.Name, "instance", v.Instance, "by_uid", uid)
	}
	return d.oneControlStatus(owner, v.Name, err)
}

// endGuestReboot cancels a reboot that the guest asked for before the block:
// the next boot would not be blocked. The guest then only powers off.
func (d *Daemon) endGuestReboot(v helperipc.VMInfo) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.guestReboots[v.Name].instance == v.Instance {
		delete(d.guestReboots, v.Name)
	}
	now, up, err := d.helperVM(v.Name)
	if err != nil {
		return fmt.Errorf("the network of %s is blocked, but the VM cannot be checked: %w", v.Name, err)
	}
	if !up || now.Instance != v.Instance {
		return fmt.Errorf("%s stopped or restarted before the block. The network of a new start is not blocked", v.Name)
	}
	return nil
}

// oneControlStatus is controlStatus of the owner of a VM, with this VM alone.
func (d *Daemon) oneControlStatus(owner int, name string, problem error) helperipc.Response {
	r := d.controlStatus(owner, false)
	r.Control.VM = slices.DeleteFunc(r.Control.VM, func(v helperipc.ControlVM) bool { return v.Name != name })
	if problem != nil {
		r.Error = problem.Error()
	}
	return r
}

// pruneBlocks forgets the blocks of boots that ended.
func (s controlState) pruneBlocks(live []helperipc.VMInfo) (changed bool) {
	for id := range s.Blocks {
		if !slices.ContainsFunc(live, func(v helperipc.VMInfo) bool { return v.Instance == id }) {
			delete(s.Blocks, id)
			changed = true
		}
	}
	return changed
}

// controlVMAction acts on exact instances with bounded concurrency. Intent and
// pre-existing pauses are durable before any QMP command. A failed release keeps
// the scope's traffic hold and can be retried without resuming replacements.
func (d *Daemon) controlVMAction(s *controlState, scope int, pause bool) error {
	live, err := d.controlList()
	if err != nil {
		return err
	}
	up := map[string]helperipc.VMInfo{}
	for _, v := range live {
		up[v.Instance] = v
	}
	type outcome struct {
		id  string
		err error
	}
	var targets []controlTarget
	for id, t := range s.Targets {
		if scope != controlHost && (!t.OwnerKnown || t.Owner != scope) {
			continue
		}
		if v, ok := up[id]; !ok || v.Name != t.Name {
			delete(s.Targets, id)
			continue
		}
		if !pause && t.OwnerKnown && s.held(t.Owner, scope) {
			continue
		}
		if !pause && !t.Resume {
			delete(s.Targets, id)
			continue
		}
		targets = append(targets, t)
	}
	if len(targets) == 0 {
		return nil
	}
	outcomes := make(chan outcome, len(targets))
	jobs := make(chan controlTarget)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range jobs {
				op := helperipc.OpResume
				if pause {
					op = helperipc.OpPause
				}
				r, e := d.Helper.Do(helperipc.Request{Op: op, Name: t.Name, ExpectedInstance: t.Instance})
				if e == nil && r.Error != "" {
					e = errors.New(r.Error)
				}
				outcomes <- outcome{t.Instance, e}
			}
		}()
	}
	for _, t := range targets {
		jobs <- t
	}
	close(jobs)
	wg.Wait()
	close(outcomes)
	var problems []string
	for o := range outcomes {
		t := s.Targets[o.id]
		if o.err != nil {
			t.Problem = o.err.Error()
			s.Targets[o.id] = t
			problems = append(problems, t.Name+": "+t.Problem)
		} else if pause {
			t.Problem = ""
			s.Targets[o.id] = t
		} else {
			delete(s.Targets, o.id)
		}
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("the change is not complete, so the network stays blocked: %s", strings.Join(problems, "; "))
	}
	return nil
}

// ReconcileControls reapplies pause intent after a daemon restart, before new
// workloads can start. An interrupted release never resumes anything by itself.
func (d *Daemon) ReconcileControls() {
	s, _ := d.Controls.snapshot()
	if len(s.Blocks) > 0 && d.Controls.changeable() == nil {
		// A block whose boot cannot be checked stays.
		if live, err := d.controlList(); err != nil {
			d.Log.Warn("could not check the network blocks of single VMs. They stay active", "err", err)
		} else if s.pruneBlocks(live) {
			if err := d.Controls.save(s, false); err != nil {
				d.Log.Error("could not save the network blocks of single VMs", "err", err)
			}
		}
	}
	for uid, h := range s.Holds {
		if !h.VMs || h.Releasing {
			continue
		}
		caller := uid
		all := uid == controlHost
		if all {
			caller = 0
		}
		r := d.controlRequest(caller, helperipc.Request{Op: helperipc.OpControl, All: all, ControlAction: helperipc.ControlVMsPause})
		if r.Error != "" {
			d.Log.Error("could not pause the VMs again after a restart of the daemon", "scope", uid, "err", r.Error)
		}
	}
}
func (d *Daemon) executionAllowed(owner int) error {
	if d.Controls.executionHeld(owner) {
		return errors.New("the VMs are paused with scuro control. To see who paused them, run scuro control status. To resume them, run scuro control vms resume")
	}
	return nil
}
func (d *Daemon) executionAllowedName(name string) error {
	if d.Controls == nil {
		return nil
	}
	v, up, err := d.helperVM(name)
	if err != nil {
		return err
	}
	if up {
		s, _ := d.Controls.snapshot()
		if owner, known := d.controlOwner(v, s); known {
			return d.executionAllowed(owner)
		}
		if d.Controls.executionHeld(controlHost) {
			return errors.New("root paused the VMs of all users with scuro control")
		}
	}
	if sv, ok := d.saved().Get(name); ok {
		return d.executionAllowed(sv.Owner)
	}
	return nil
}
