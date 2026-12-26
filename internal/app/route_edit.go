package app

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// RouteEdit is one permission: From may connect to To on Port. From may be
// "host" or PEER/NAME (a caller on a paired host), To may be NAME.PEER (a
// VM on a paired host).
type RouteEdit struct {
	From, To string
	Port     int
	Connect  bool // give it; false takes it away
}

func (e RouteEdit) String() string { return fmt.Sprintf("%s → %s · TCP %d", e.From, e.To, e.Port) }

// RouteSide is the change to the policy of one VM.
type RouteSide struct {
	VM      string
	Caller  bool   // the caller's outgoing rule; false: the listener's rule
	What    string // the change, in words
	Policy  []byte // the new policy
	Base    string // the policy in force it was made from
	Running bool
	Changes []string // the daemon's preview
	Blocker string   // why the running VM cannot take it; "" when it can
	Dropped []string // local ports that go with the rule
	// Repair: the rules in force already say what was asked, but the VM's
	// saved policy does not, so its next start would bring the old rule
	// back. The side makes the same change to the saved policy only and
	// changes nothing live.
	Repair bool
	// SavedPolicy and SavedBase: a running VM's saved policy, which holds
	// other rules than the ones in force, with the same change. It is
	// saved for the next start in place of Policy, so the other
	// differences stay as they are (helperipc.Request.SavedPolicy).
	SavedPolicy []byte
	SavedBase   string
}

// RouteProject is a personal project whose record names the route, or, for
// a new route, lists both ends as VM members.
type RouteProject struct {
	Name, Path string
	Listed     bool // the record lists the route
}

// RoutePlan is a route change, read and checked, before anything is written.
type RoutePlan struct {
	Edit          RouteEdit
	Sides         []RouteSide // in the order they are written
	Unavailable   []string    // ends whose policy is not available: they stay as they are
	Stays         []string    // the other rules of the changed VMs that stay
	Projects      []RouteProject
	ProjectIssues []string
	Problem       string // why nothing can be changed; "" when the plan can be applied
	// Nothing: the policies already say what was asked, and no project
	// record says otherwise. With no Sides but records that do, the plan
	// only updates those records (ProjectsPending).
	Nothing bool
}

// ProjectsPending are the projects whose record still says otherwise than
// the change: they list a removed route, or have both ends of a new one as
// members without listing it.
func (p RoutePlan) ProjectsPending() []RouteProject {
	var out []RouteProject
	for _, pr := range p.Projects {
		if pr.Listed != p.Edit.Connect {
			out = append(out, pr)
		}
	}
	return out
}

// Blocked reports whether a side cannot change while its VM runs.
func (p RoutePlan) Blocked() bool {
	return slices.ContainsFunc(p.Sides, func(s RouteSide) bool { return s.Blocker != "" })
}

// Digest names the plan's exact content: the same digest read again means
// that nothing it shows has changed.
func (p RoutePlan) Digest() string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%d|%t|%s|%t\n", p.Edit.From, p.Edit.To, p.Edit.Port, p.Edit.Connect, p.Problem, p.Nothing)
	for _, s := range p.Sides {
		fmt.Fprintf(h, "%s|%s|%s|%t|%t|%s\n%s\n%s\n", s.VM, s.Base, s.Blocker, s.Running, s.Repair, s.SavedBase, s.Policy, s.SavedPolicy)
	}
	fmt.Fprintf(h, "%s\n", strings.Join(p.Unavailable, ","))
	for _, pr := range p.Projects {
		fmt.Fprintf(h, "%s|%t\n", pr.Path, pr.Listed)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// remoteTo splits NAME.PEER, a VM on a paired host.
func remoteTo(to string) (vm, peer string, ok bool) { return policy.SplitRemoteName(to) }

// PlanRoute reads the policies this account manages and prepares the change
// in each end that has one. An end whose policy is not available is never
// read or guessed at: a removal leaves it alone, and a new route needs both
// ends.
func PlanRoute(be Backend, e RouteEdit) RoutePlan {
	plan := RoutePlan{Edit: e}
	if e.Port < 1 || e.Port > 65535 {
		plan.Problem = "Choose a port from 1 to 65535"
		return plan
	}
	if e.From == e.To {
		plan.Problem = "Choose two different VMs"
		return plan
	}
	// Only the two ends are read: a list of every VM's policy can
	// outgrow one reply. They are read from one policy state, as a
	// project check reads its members: an end read before a change and
	// the other after it could show a route that never worked.
	var local []string
	for _, n := range []string{e.From, e.To} {
		if n == policy.PeerHost || strings.Contains(n, "/") || strings.Contains(n, ".") {
			continue // the host, or a VM on a paired host
		}
		local = append(local, n)
	}
	vms := NewVMPolicies(be)
	consistent := false
	for range projectReadTries {
		vms.begin()
		for _, n := range local {
			vms.get(n)
		}
		names := vms.end()
		if consistent = vms.consistent(names); consistent {
			break
		}
		vms.forget(names)
	}
	if !consistent {
		plan.Problem = "VM permissions changed during the review. Review the route again"
		return plan
	}
	all := map[string]helperipc.VMPolicy{}
	for _, n := range local {
		p, err := vms.get(n)
		switch {
		case err == nil:
			all[n] = p
		case !errors.Is(err, errNoSavedVM):
			plan.Problem = "The VM policies cannot be read: " + term.Sentence(term.ErrText(err))
			return plan
		}
	}
	_, _, remoteCaller := policy.SplitRemoteFrom(e.From)
	_, _, toRemote := remoteTo(e.To)
	callerVM := e.From != policy.PeerHost && !remoteCaller
	listenerVM := !toRemote
	if e.Connect && (!callerVM || !listenerVM) {
		plan.Problem = "Connect joins two VMs of this host. Host access and paired hosts are set in each VM's policy"
		return plan
	}
	type end struct {
		name   string
		caller bool
	}
	var ends []end
	if listenerVM {
		ends = append(ends, end{e.To, false})
	}
	if callerVM {
		ends = append(ends, end{e.From, true})
	}
	if !e.Connect {
		slices.Reverse(ends) // the caller first: nothing is left open halfway
	}
	for _, x := range ends {
		v, ok := all[x.name]
		if !ok {
			if e.Connect {
				plan.Problem = "The policy of " + x.name + " is not available to this account. Both ends of a new route must be VMs it manages"
				return plan
			}
			plan.Unavailable = append(plan.Unavailable, x.name)
			continue
		}
		before, text, err := vmPolicyText(v, x.name)
		if err != nil {
			plan.Problem = "The policy of " + x.name + " cannot be read: " + term.Sentence(term.ErrText(err))
			return plan
		}
		side := RouteSide{VM: x.name, Caller: x.caller, Base: v.Base, Running: v.Running}
		edit := listenerEdit(e)
		if x.caller {
			edit = callerEdit(e)
		}
		out, err := EditNetwork(text, edit)
		if err != nil {
			plan.Problem = "The policy of " + x.name + " cannot be changed: " + term.Sentence(term.ErrText(err))
			return plan
		}
		// A running VM whose saved policy holds other rules: the same
		// change is made to the saved copy, and the other differences
		// stay as they are.
		var savedOut []byte
		if v.Running && v.SavedDiffers {
			savedOut, err = savedCopy(v, edit)
			if err != nil {
				plan.Problem = "The saved policy of " + x.name + " cannot be changed: " + term.Sentence(term.ErrText(err))
				return plan
			}
			side.SavedPolicy, side.SavedBase = savedOut, v.SavedBase
		}
		if out == nil {
			if savedOut != nil && string(savedOut) != v.SavedText {
				side.Policy, side.Repair = text, true
				side.What = "Update only the saved rule for " + x.name + ". The active rule already matches"
				plan.Sides = append(plan.Sides, side)
			}
			continue // already as asked
		}
		after, err := policy.Parse(out)
		if err != nil {
			plan.Problem = "The policy of " + x.name + " cannot be changed: " + term.Sentence(term.ErrText(err))
			return plan
		}
		side.Policy = out
		side.What = sideText(e, x.caller, x.name, v.Running)
		for _, lp := range before.Network.LocalPorts {
			if !slices.Contains(after.Network.LocalPorts, lp) {
				side.Dropped = append(side.Dropped, fmt.Sprintf("local port %d (to %s:%d)", lp.Local, lp.To, lp.Port))
			}
		}
		plan.Stays = append(plan.Stays, staying(after, e, x.caller, x.name)...)
		resp, err := be(helperipc.Request{Op: helperipc.OpApply, Policy: string(out), Name: x.name, ApplyBase: v.Base, SavedPolicy: string(side.SavedPolicy), SavedBase: side.SavedBase, DryRun: true})
		switch {
		case err != nil:
			plan.Problem = "The daemon did not answer the preview for " + x.name + ": " + term.Sentence(term.ErrText(err))
			return plan
		case resp.Apply != nil && resp.Apply.RequiresStop:
			side.Blocker = term.Sentence(term.Tidy(term.WithoutComponent(resp.Error)))
		case resp.Error != "":
			plan.Problem = "The change to " + x.name + " was refused: " + term.Sentence(term.Tidy(term.WithoutComponent(resp.Error)))
			return plan
		case resp.Apply != nil:
			side.Changes = resp.Apply.Changes
		}
		plan.Sides = append(plan.Sides, side)
	}
	plan.Projects, plan.ProjectIssues = routeProjects(e)
	// A change whose policy writes are done but whose project update
	// failed is planned again as the update alone.
	plan.Nothing = len(plan.Sides) == 0 && len(plan.ProjectsPending()) == 0
	return plan
}

// callerEdit changes the caller's outgoing rule.
func callerEdit(e RouteEdit) func(*NetRules) bool {
	return func(n *NetRules) bool {
		if vm, peer, ok := remoteTo(e.To); ok {
			r := policy.RemoteRoute{Peer: peer, VM: vm, Port: e.Port}
			if e.Connect || !slices.Contains(n.Remote, r) {
				return false
			}
			n.Remote = slices.DeleteFunc(n.Remote, func(x policy.RemoteRoute) bool { return x == r })
			return true
		}
		route := policy.Route{To: e.To, Port: e.Port}
		has := slices.Contains(n.Routes, route)
		switch {
		case e.Connect && !has:
			n.Routes = append(n.Routes, route)
			return true
		case !e.Connect && has:
			n.Routes = slices.DeleteFunc(n.Routes, func(r policy.Route) bool { return r == route })
			return true
		}
		return false
	}
}

// listenerEdit adds or takes away one caller of the listener's port. The
// other callers of the port stay; the port's entry goes with its last
// caller.
func listenerEdit(e RouteEdit) func(*NetRules) bool {
	return func(n *NetRules) bool {
		for i, l := range n.Listen {
			if l.Port != e.Port {
				continue
			}
			has := slices.Contains(l.From, e.From)
			switch {
			case e.Connect && !has:
				n.Listen[i].From = append(slices.Clone(l.From), e.From)
				return true
			case !e.Connect && has:
				n.Listen[i].From = slices.DeleteFunc(slices.Clone(l.From), func(f string) bool { return f == e.From })
				if len(n.Listen[i].From) == 0 {
					n.Listen = slices.Delete(n.Listen, i, i+1)
				}
				return true
			}
			return false
		}
		if e.Connect {
			n.Listen = append(n.Listen, policy.Listen{Port: e.Port, From: []string{e.From}})
			return true
		}
		return false
	}
}

// sideText says what a side's change does.
func sideText(e RouteEdit, caller bool, vm string, running bool) string {
	when := "now and at the next start"
	if !running {
		when = "for the next start"
	}
	switch {
	case caller && e.Connect:
		return fmt.Sprintf("Add the outgoing rule to %s:%d, %s", e.To, e.Port, when)
	case caller:
		return fmt.Sprintf("Remove the outgoing rule to %s:%d, %s", e.To, e.Port, when)
	case e.Connect:
		return fmt.Sprintf("Let %s connect on port %d, %s", e.From, e.Port, when)
	}
	return fmt.Sprintf("Remove %s from the callers of port %d, %s", e.From, e.Port, when)
}

// staying lists the rules of the same kind that stay in p, the changed
// policy of vm: its other outgoing rules, or the other callers of the port.
func staying(p *policy.Policy, e RouteEdit, caller bool, vm string) []string {
	var out []string
	if caller {
		for _, r := range p.Network.Routes {
			out = append(out, fmt.Sprintf("%s → %s:%d stays", vm, r.To, r.Port))
		}
		for _, r := range p.Network.Remote {
			out = append(out, fmt.Sprintf("%s → %s.%s:%d stays", vm, r.VM, r.Peer, r.Port))
		}
		return out
	}
	for _, l := range p.Network.Listen {
		if l.Port != e.Port {
			continue
		}
		for _, f := range l.From {
			out = append(out, fmt.Sprintf("%s → %s:%d stays", f, vm, l.Port))
		}
	}
	return out
}

// routeProjects are the personal projects whose record lists the route, and,
// for a new route, those with both ends as VM members.
func routeProjects(e RouteEdit) ([]RouteProject, []string) {
	paths, issues := personalProjectPaths()
	var out []RouteProject
	want := policy.ProjectRoute{From: e.From, To: e.To, Port: e.Port}
	for _, path := range paths {
		root, p, err := OpenProjectFile(path)
		if err != nil {
			issues = append(issues, term.Sentence(term.ErrText(err)))
			continue
		}
		root.Close()
		vm := func(n string) bool {
			return slices.ContainsFunc(p.Members, func(m policy.ProjectMember) bool { return m.Name == n && m.File == "" })
		}
		listed := slices.Contains(p.Routes, want)
		if listed || (e.Connect && vm(e.From) && vm(e.To)) {
			out = append(out, RouteProject{Name: ProjectName(path), Path: path, Listed: listed})
		}
	}
	return out, issues
}

// RouteStep is the outcome of one write of a route change.
type RouteStep struct {
	What   string
	Result string // "Completed", "Partial" (live, not saved), "Failed", "Unknown" or "Skipped"
	Why    string
}

// ApplyRoutePlan writes a plan's sides in order, then the records of the
// projects named in update. A failed step stops the rest, which are
// Skipped: nothing is undone by giving access back. A side whose rules are
// live but were not saved is Partial: the other sides still go ahead, so
// that a removal takes effect at both ends now, but the project records
// are Skipped, so they keep saying what the saved policies say. Planning
// the same change again finds the unsaved side and saves it (a Repair side).
// A Repair side changes only the rule asked for in the saved policy.
func ApplyRoutePlan(be Backend, plan RoutePlan, update []string) []RouteStep {
	var steps []RouteStep
	stop, partial := false, false
	for _, s := range plan.Sides {
		what := "Change " + s.VM
		if s.Repair {
			what = "Save the change for " + s.VM
		}
		step := RouteStep{What: what, Result: "Skipped"}
		if !stop {
			resp, err := be(helperipc.Request{Op: helperipc.OpApply, Policy: string(s.Policy), Name: s.VM, ApplyBase: s.Base, SavedPolicy: string(s.SavedPolicy), SavedBase: s.SavedBase})
			switch {
			case err != nil:
				step.Result, step.Why, stop = "Unknown", "The daemon did not answer: "+term.Sentence(term.ErrText(err)), true
			case resp.Error != "":
				step.Result, step.Why, stop = "Failed", term.Sentence(term.Tidy(term.WithoutComponent(resp.Error))), true
			case resp.Apply != nil && resp.Apply.SaveFailed:
				step.Result, step.Why, partial = "Partial", "The rule is active but unsaved. Restarting restores the previous rule. Review the change again before restarting", true
			default:
				step.Result = "Completed"
			}
		}
		steps = append(steps, step)
	}
	for _, path := range update {
		step := RouteStep{What: "Update project " + ProjectName(path), Result: "Skipped"}
		if partial && !stop {
			step.Why = "A VM policy was not saved. Save the rule before updating the project"
		}
		if !stop && !partial {
			if err := editRouteRecord(path, plan.Edit); err != nil {
				step.Result, step.Why = "Failed", term.Sentence(term.ErrText(err))
			} else {
				step.Result = "Completed"
			}
		}
		steps = append(steps, step)
	}
	return steps
}

// editRouteRecord adds the route to the project's record, or takes it away.
func editRouteRecord(path string, e RouteEdit) error {
	pe, err := OpenProjectEdit(path)
	if err != nil {
		return err
	}
	defer pe.Close()
	r := policy.ProjectRoute{From: e.From, To: e.To, Port: e.Port}
	has := slices.Contains(pe.p.Routes, r)
	switch {
	case e.Connect && !has:
		pe.p.Routes = append(pe.p.Routes, r)
	case !e.Connect && has:
		pe.p.Routes = slices.DeleteFunc(pe.p.Routes, func(x policy.ProjectRoute) bool { return x == r })
	default:
		return nil
	}
	return pe.Commit()
}

// ErrRouteChanged: the policies or projects are not as the review showed.
var ErrRouteChanged = errors.New("the rules changed while the review was open. Nothing was changed. Review the route again")

// savedCopy returns a running VM's saved policy with edit made to it, for a
// VM whose saved rules differ from the ones in force. When the saved policy
// already says what was asked, it is returned as it is, so the apply keeps
// it rather than saving the rules in force over it.
func savedCopy(v helperipc.VMPolicy, edit func(*NetRules) bool) ([]byte, error) {
	if v.SavedText == "" || v.SavedBase == "" {
		return nil, errors.New("the daemon did not send the saved policy")
	}
	out, err := EditNetwork([]byte(v.SavedText), edit)
	if err != nil {
		return nil, err
	}
	if out == nil {
		out = []byte(v.SavedText)
	}
	return out, nil
}
