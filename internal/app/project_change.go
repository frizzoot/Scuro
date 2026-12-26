package app

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// ProjectRun is how a project change runs. The zero value saves it.
type ProjectRun struct {
	DryRun bool // find the change, and save nothing
	// Base is the Base of a change that was reviewed. Any other change is
	// refused with ErrChangeReviewed. "" makes no such check.
	Base string
}

// ErrChangeReviewed refuses a change that is not the one reviewed.
var ErrChangeReviewed = &HintError{Msg: "the project or a policy changed after the review. Nothing was changed",
	Hint: "Review the change again with -dry-run"}

// ProjectChange is what a command changed in a project, or would change.
type ProjectChange struct {
	Project  string // the project's name
	Path     string
	Name     string // the member added or removed
	Added    []policy.ProjectRoute
	Removed  []policy.ProjectRoute
	HostOn   []string // members whose host commands the project now lists
	HostOff  []string
	Policies []PolicyChange // policies that connect or disconnect changes, in order
	Blocked  []RouteCheck   // routes that do not work: never listed
	Stays    *MemberReview  // for a removal: the access that stays
	// Base stands for the project file, the policies read and this change:
	// see ProjectRun.
	Base string
}

// When a changed policy takes effect.
const (
	WhenNow       = "now"        // in the running VM and at its next start
	WhenNextStart = "next_start" // the VM is stopped, or runs with these rules already
	WhenFile      = "file"       // a policy file: when it is applied to a VM
)

// PolicyChange is what a change does to one member's policy.
type PolicyChange struct {
	Member       string
	File         string // for a member that is a policy file
	When         string
	Changes      []string // "+ rule", "- rule" or "~ setting"
	SavedChanges []string // the same for the saved policy of a running VM, when it differs
	done         string   // once it is saved: how
}

func (p PolicyChange) rows() [][2]string {
	if p.done != "" {
		return [][2]string{{"Policy", p.Member + ": " + p.done}}
	}
	when := map[string]string{WhenNow: "now and at the next start", WhenNextStart: "at the next start", WhenFile: "in " + p.File}[p.When]
	lines := p.Changes
	if len(lines) == 0 {
		lines = p.SavedChanges
	}
	if len(lines) == 0 {
		return [][2]string{{"Policy", p.Member + ", " + when}}
	}
	var rows [][2]string
	for _, l := range lines {
		rows = append(rows, [2]string{"Policy", p.Member + ", " + when + ": " + l})
	}
	return rows
}

// Count is how many changes there are.
func (c ProjectChange) Count() int {
	return len(c.Added) + len(c.Removed) + len(c.HostOn) + len(c.HostOff) + len(c.Policies)
}

func (c ProjectChange) Changed() bool { return c.Count() > 0 }

// Rows are the changes, one in each row.
func (c ProjectChange) Rows() [][2]string {
	var rows [][2]string
	for _, r := range c.Added {
		rows = append(rows, [2]string{"Added", RouteText(r)})
	}
	for _, r := range c.Removed {
		rows = append(rows, [2]string{"Removed", RouteText(r)})
	}
	for _, n := range c.HostOn {
		rows = append(rows, [2]string{"Host Exec", "On for " + n})
	}
	for _, n := range c.HostOff {
		rows = append(rows, [2]string{"Host Exec", "Off for " + n})
	}
	for _, p := range c.Policies {
		rows = append(rows, p.rows()...)
	}
	return rows
}

// Lines are the rows as text.
func (c ProjectChange) Lines() []string {
	lines := []string{}
	for _, r := range c.Rows() {
		lines = append(lines, r[0]+" "+r[1])
	}
	return lines
}

func routesJSON(routes []policy.ProjectRoute) []map[string]any {
	out := []map[string]any{}
	for _, r := range routes {
		out = append(out, map[string]any{"from": r.From, "to": r.To, "port": r.Port})
	}
	return out
}

// JSON is the change as project commands give it with -json. A preview has
// the base that binds a later run to it.
func (c ProjectChange) JSON(action string, dryRun bool) map[string]any {
	policies := []map[string]any{}
	for _, p := range c.Policies {
		policies = append(policies, map[string]any{"member": p.Member, "file": nilIfEmpty(p.File), "when": p.When,
			"changes": nonNil(p.Changes), "saved_changes": nonNil(p.SavedChanges)})
	}
	blocked := c.Blocked
	if blocked == nil {
		blocked = []RouteCheck{}
	}
	out := map[string]any{
		"action": "project " + action, "project": c.Project, "path": c.Path, "dry_run": dryRun,
		"changed":       c.Name != "" || c.Changed(),
		"added":         routesJSON(c.Added),
		"removed":       routesJSON(c.Removed),
		"host_exec_on":  nonNil(c.HostOn),
		"host_exec_off": nonNil(c.HostOff),
		"policies":      policies,
		"blocked":       blocked,
	}
	if c.Name != "" {
		out["member"] = c.Name
	}
	if dryRun {
		out["base"] = c.Base
	}
	if v := c.Stays; v != nil {
		out["stays"] = map[string]any{"both_policies": routesJSON(v.Both), "member_policy": routesJSON(v.MemberSide),
			"host_exec": v.HostExec, "unknown": nonNil(v.Unknown), "also_in": nonNil(v.Also), "also_in_unknown": v.AlsoUnknown}
	}
	return out
}

// PartialError is a change that stopped after a part of it was saved, or
// after a request whose result is not known.
type PartialError struct {
	Err     error
	Saved   []string // the members whose policies were changed
	Step    string   // what failed: "policy:MEMBER" or "project"
	Unknown bool     // the daemon did not answer: the step can have been done
}

func (e *PartialError) Error() string { return e.Err.Error() }
func (e *PartialError) Unwrap() error { return e.Err }

// finish saves a change that touches only the project file.
func (e *projectEdit) finish(change ProjectChange, run ProjectRun) (ProjectChange, error) {
	change, data, err := e.review(change, nil, run)
	if err != nil || data == nil {
		return change, err
	}
	return change, e.save(data)
}

// review sets the change's base, and refuses a change that is not the one
// reviewed. It returns the new project file, or nil when there is nothing
// to save.
func (e *projectEdit) review(change ProjectChange, edits []policyEdit, run ProjectRun) (ProjectChange, []byte, error) {
	data, err := e.render()
	if err == nil {
		err = e.unchanged()
	}
	if err != nil {
		return ProjectChange{}, nil, fmt.Errorf("cannot change %s. %s. Nothing was changed", e.name(), strings.TrimSuffix(term.Sentence(term.ErrText(err)), "."))
	}
	change.Base = e.base(change, data, edits)
	if run.Base != "" && run.Base != change.Base {
		return ProjectChange{}, nil, ErrChangeReviewed
	}
	if run.DryRun || change.Name == "" && !change.Changed() {
		return change, nil, nil
	}
	return change, data, nil
}

// base is a digest of everything a review of the change is about.
func (e *projectEdit) base(change ProjectChange, data []byte, edits []policyEdit) string {
	type edit struct {
		Member           policy.ProjectMember
		Text, Out, Saved []byte
		Base, SavedBase  string
	}
	all := struct {
		Path     string
		Old, New []byte
		Change   ProjectChange
		Edits    []edit
	}{Path: e.path, Old: e.Original, New: data, Change: change}
	for _, pe := range edits {
		all.Edits = append(all.Edits, edit{Member: pe.m, Text: pe.text, Out: pe.out, Saved: pe.saved, Base: pe.base, SavedBase: pe.savedBase})
	}
	text, err := json.Marshal(all)
	if err != nil {
		panic(err) // plain data
	}
	return fmt.Sprintf("%x", sha256.Sum256(text))
}

// request asks the daemon to make the edit of a VM's policy, or to say what
// it would do.
func (pe policyEdit) request(dryRun bool) helperipc.Request {
	return helperipc.Request{Op: helperipc.OpApply, Name: pe.m.Name, Policy: string(pe.out), ApplyBase: pe.base,
		SavedPolicy: string(pe.saved), SavedBase: pe.savedBase, DryRun: dryRun}
}

// previewPolicy says what an edit does, and saves nothing. Scuro refuses
// here what it would refuse to apply.
func previewPolicy(be Backend, pe policyEdit) (PolicyChange, error) {
	pc := PolicyChange{Member: pe.m.Name, File: pe.m.File, When: WhenFile}
	cannot := "cannot change the policy of " + pe.m.Name + ". "
	if pe.m.File != "" {
		old, err := policy.Parse(pe.text)
		if err != nil {
			return pc, errors.New(cannot + term.Sentence(term.ErrText(err)))
		}
		p, err := policy.Parse(pe.out)
		if err != nil {
			return pc, errors.New(cannot + term.Sentence(term.ErrText(err)))
		}
		pc.Changes = daemon.NetworkChanges(&old.Network, &p.Network)
		return pc, nil
	}
	resp, err := be(pe.request(true))
	switch {
	case err != nil:
		return pc, fmt.Errorf("%sThe daemon did not answer: %w", cannot, err)
	case resp.Error != "":
		return pc, errors.New(cannot + term.Sentence(term.Tidy(term.WithoutComponent(resp.Error))))
	case resp.Apply == nil:
		return pc, errors.New(cannot + "The daemon did not return a preview of the change")
	}
	pc.When, pc.Changes = WhenNextStart, slices.Clone(resp.Apply.Changes)
	if resp.Apply.Live {
		pc.SavedChanges = slices.Clone(resp.Apply.SavedChanges)
		if !pe.repair {
			pc.When = WhenNow
		}
	}
	return pc, nil
}
