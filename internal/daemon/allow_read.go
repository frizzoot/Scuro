package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"reflect"
	"slices"
	"strconv"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/router"
)

// readRule plans the exact read_only rule host:port in one policy: the policy
// in force, or the one saved for the next start. It returns the new document,
// or nil when the policy allows this already.
//
// It refuses what a small rule must not decide. With full access there is
// nothing to add. With a stored secret for the site, the new rule would also
// send the secret, so a person must look at the policy itself.
func readRule(p *policy.Policy, which, host string, port int) ([]byte, error) {
	dest := net.JoinHostPort(host, strconv.Itoa(port))
	if router.SendsCredential(p, host) {
		return nil, fmt.Errorf("%s sends a stored secret to %s, so this rule would send it too. Change the policy itself", which, host)
	}
	switch router.HostAccess(p, host, port) {
	case policy.AccessReadOnly:
		return nil, nil
	case "":
	default:
		return nil, fmt.Errorf("%s already gives full access to %s", which, dest)
	}
	next := *p
	next.Network.Egress = slices.Clone(p.Network.Egress)
	add := true
	for i, e := range next.Network.Egress {
		if e.Host == host && e.Access == policy.AccessReadOnly {
			next.Network.Egress[i].Ports = append(slices.Clone(e.Ports), port)
			slices.Sort(next.Network.Egress[i].Ports)
			add = false
			break
		}
	}
	if add {
		next.Network.Egress = append(next.Network.Egress, policy.EgressRule{Host: host, Ports: []int{port}, Access: policy.AccessReadOnly})
	}
	text, err := json.MarshalIndent(&next, "", "  ")
	if err != nil {
		return nil, err
	}
	text = append(text, '\n')
	if _, err := policy.Parse(text); err != nil {
		return nil, fmt.Errorf("%s cannot get a rule for %s: %w", which, dest, err)
	}
	return text, nil
}

const (
	activePolicy = "The active policy"
	savedPolicy  = "The policy for the next start"
)

// readPlan is readRule for both policies of a VM.
type readPlan struct{ live, saved []byte }

// planRead plans the rule for a running VM. saved is nil when its owner has no
// saved definition for it.
func planRead(live, saved *policy.Policy, host string, port int) (readPlan, error) {
	var out readPlan
	var err error
	if out.live, err = readRule(live, activePolicy, host, port); err != nil {
		return readPlan{}, err
	}
	if saved != nil {
		if out.saved, err = readRule(saved, savedPolicy, host, port); err != nil {
			return readPlan{}, err
		}
	}
	if out.live == nil && out.saved == nil {
		return readPlan{}, fmt.Errorf("%s may already read %s. Nothing was changed", live.Name, net.JoinHostPort(host, strconv.Itoa(port)))
	}
	return out, nil
}

// readBlocked says why a new read_only rule of a VM of owner would not work on
// this host now. instance is empty for a VM that does not run.
func (d *Daemon) readBlocked(owner int, instance string) error {
	if d.NoInspect {
		return errors.New("inspection is off on this host, so read-only rules do not work. Nothing was changed")
	}
	if d.Controls.TrafficBlocked(owner) || d.Controls.VMBlocked(instance) {
		return errors.New("a network block is active for this VM. Remove the block first. Nothing was changed")
	}
	return nil
}

// allowReadCheck returns a check whether OpAllowRead can add a rule to v now.
// A rule that is only missing for the next start counts too: that is what a
// change leaves behind when it could not be saved. The apply checks everything
// again, so a caller that only shows the answer needs no lock.
func (d *Daemon) allowReadCheck(v *router.VM) func(host string, port int) bool {
	saved, err := d.savedPolicyOf(v)
	if err != nil || v.Pol() == nil || d.readBlocked(v.Owner, v.Instance) != nil {
		return func(string, int) bool { return false }
	}
	return func(host string, port int) bool {
		_, err := planRead(v.Pol(), saved, host, port)
		return err == nil
	}
}

// savedPolicyOf is the policy saved for the next start of v, or nil when its
// owner has none.
func (d *Daemon) savedPolicyOf(v *router.VM) (*policy.Policy, error) {
	sv, ok := d.savedOf(v.Name, v.Owner)
	if !ok {
		return nil, nil
	}
	p, err := policy.Parse([]byte(sv.Policy))
	if err != nil {
		return nil, fmt.Errorf("the saved policy of %s cannot be read. Nothing was changed: %w", v.Name, err)
	}
	return p, nil
}

// allowRead answers OpAllowRead. It makes the new policies from the state of
// this moment and then goes the way of every other policy change, so an apply
// that is bound to a preview is refused when anything changed since. Call with
// d.mu held.
func (d *Daemon) allowRead(uid int, req helperipc.Request) helperipc.Response {
	fail := func(err error) helperipc.Response { return helperipc.Response{Error: err.Error()} }
	if !reflect.DeepEqual(req, helperipc.Request{Op: req.Op, Name: req.Name, AllowRead: req.AllowRead, DryRun: req.DryRun,
		ApplyBase: req.ApplyBase, ExpectedInstance: req.ExpectedInstance}) {
		return fail(errors.New("daemon: allow-read accepts only a VM, a rule and the checks of an apply"))
	}
	if err := d.canManage(uid, req.Name); err != nil {
		return fail(err)
	}
	text, portText, err := net.SplitHostPort(req.AllowRead)
	host := router.NormalizeHost(text)
	port, perr := strconv.Atoi(portText)
	if err != nil || perr != nil || host == "" || port < 1 || port > 65535 {
		return fail(errors.New("the rule must be a full host name and a port, such as example.org:443. Nothing was changed"))
	}
	apply := helperipc.Request{Op: helperipc.OpApply, Name: req.Name, DryRun: req.DryRun, ApplyBase: req.ApplyBase}
	v, running := d.VMs.ByName(req.Name)
	if req.ExpectedInstance != "" && (!running || v.Instance != req.ExpectedInstance) {
		return fail(fmt.Errorf("%s has stopped, restarted or was replaced since instance %s. Nothing was changed", req.Name, req.ExpectedInstance))
	}
	if !running {
		sv, ok := d.saved().Get(req.Name)
		if !ok {
			return fail(fmt.Errorf("no VM called %s", req.Name))
		}
		if err := d.canManageSaved(uid, sv); err != nil {
			return fail(err)
		}
		if err := d.readBlocked(sv.Owner, ""); err != nil {
			return fail(err)
		}
		p, err := policy.Parse([]byte(sv.Policy))
		if err != nil {
			return fail(fmt.Errorf("the saved policy of %s cannot be read. Nothing was changed: %w", req.Name, err))
		}
		next, err := readRule(p, savedPolicy, host, port)
		if err != nil {
			return fail(err)
		}
		if next == nil {
			return fail(fmt.Errorf("%s may already read %s. Nothing was changed", req.Name, net.JoinHostPort(host, portText)))
		}
		apply.Policy = string(next)
		return d.applyRequest(uid, apply)
	}
	live := v.Pol()
	if live == nil {
		return fail(fmt.Errorf("the policy of the running VM %s is not available. Nothing was changed", req.Name))
	}
	if err := d.readBlocked(v.Owner, v.Instance); err != nil {
		return fail(err)
	}
	saved, err := d.savedPolicyOf(v)
	if err != nil {
		return fail(err)
	}
	plan, err := planRead(live, saved, host, port)
	if err != nil {
		return fail(err)
	}
	if plan.live == nil {
		if plan.live, err = json.Marshal(live); err != nil {
			return fail(err)
		}
	}
	apply.Policy = string(plan.live)
	if sv, ok := d.savedOf(v.Name, v.Owner); ok {
		// Always the saved policy with the same rule, never the policy in
		// force in its place: other changes for the next start stay.
		apply.SavedBase, apply.SavedPolicy = savedBase(sv), sv.Policy
		if plan.saved != nil {
			apply.SavedPolicy = string(plan.saved)
		}
	}
	return d.applyRequest(uid, apply)
}
