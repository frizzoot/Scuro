package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// vmPolicies reads the policies of the VMs that projects name from Scuro,
// each once, when first needed, so that checking several projects asks
// the daemon once for each VM. It asks for each VM by name: a list of every
// VM's policy can outgrow one reply. Each read carries the daemon's policy
// generation, so a check of several VMs can tell whether they were read
// from one state (consistent).
type vmPolicies struct {
	be   Backend
	read map[string]vmPolicyRead
	// touched: the names asked for since begin.
	touched map[string]bool
}

type vmPolicyRead struct {
	p   helperipc.VMPolicy
	gen string // the daemon's policy generation; "" when not known
	err error
}

func NewVMPolicies(be Backend) *vmPolicies {
	return &vmPolicies{be: be, read: map[string]vmPolicyRead{}}
}

func (v *vmPolicies) get(name string) (helperipc.VMPolicy, error) {
	if v.touched != nil {
		v.touched[name] = true
	}
	r, ok := v.read[name]
	if !ok {
		if v.be == nil {
			r.err = errors.New("the saved VMs were not read")
		} else {
			r.p, r.gen, r.err = namedPolicyAt(v.be, name)
		}
		v.read[name] = r
	}
	return r.p, r.err
}

// begin starts recording the names that are read; end returns them.
func (v *vmPolicies) begin() { v.touched = map[string]bool{} }

func (v *vmPolicies) end() []string {
	names := make([]string, 0, len(v.touched))
	for n := range v.touched {
		names = append(names, n)
	}
	v.touched = nil
	slices.Sort(names)
	return names
}

// forget drops the reads of names, so they are read again.
func (v *vmPolicies) forget(names []string) {
	for _, n := range names {
		delete(v.read, n)
	}
}

// consistent reports whether the reads of names saw one policy state: all
// carry the same generation. Reads without a generation are confirmed by
// reading each again and finding the same answer.
func (v *vmPolicies) consistent(names []string) bool {
	if len(names) < 2 || v.be == nil {
		return true
	}
	gen, known := v.read[names[0]].gen, true
	for _, n := range names {
		r := v.read[n]
		if r.gen == "" {
			known = false
		} else if r.gen != gen {
			return false
		}
	}
	if known {
		return true
	}
	for _, n := range names {
		was := v.read[n]
		p, gen, err := namedPolicyAt(v.be, n)
		if (err == nil) != (was.err == nil) || (err != nil && err.Error() != was.err.Error()) ||
			gen != was.gen || !reflect.DeepEqual(p, was.p) {
			return false
		}
	}
	return true
}

// namedPolicyAt reads the policy of one VM, the one in force when it runs,
// else its saved one, and the policy generation of the daemon.
func namedPolicyAt(be Backend, name string) (helperipc.VMPolicy, string, error) {
	resp, err := be(helperipc.Request{Op: helperipc.OpPolicies, Name: name})
	if err != nil {
		return helperipc.VMPolicy{}, "", fmt.Errorf("cannot read the saved VMs. The daemon did not answer: %w", err)
	}
	if resp.Error != "" {
		return helperipc.VMPolicy{}, "", errors.New(resp.Error)
	}
	for _, p := range resp.Policies {
		if p.Name == name {
			return p, resp.PolicyGeneration, nil
		}
	}
	return helperipc.VMPolicy{}, resp.PolicyGeneration, fmt.Errorf("%w is named %s", errNoSavedVM, name)
}

// errNoSavedVM: no VM that this account manages has the name.
var errNoSavedVM = errors.New("no saved VM")

// vmPolicyText is the saved policy of name as an indented document.
func vmPolicyText(v helperipc.VMPolicy, name string) (*policy.Policy, []byte, error) {
	var b bytes.Buffer
	if err := json.Indent(&b, []byte(v.Text), "", "  "); err != nil {
		return nil, nil, err
	}
	b.WriteByte('\n')
	p, err := policy.Parse(b.Bytes())
	if err != nil {
		return nil, nil, err
	}
	if p.Name != name {
		return nil, nil, errors.New("the saved policy names a different VM")
	}
	return p, b.Bytes(), nil
}

// JoinProject adds a new VM to a project: make saves the VM, with the
// project held so that nothing else changes it in between. A VM that was
// saved but could not join stays saved, and the error says so.
func JoinProject(be Backend, ref, name string, make func() error) (ProjectChange, error) {
	e, err := OpenProjectEdit(ref)
	if err != nil {
		return ProjectChange{}, err
	}
	defer e.Close()
	if err := e.CanAdd(name); err != nil {
		return ProjectChange{}, err
	}
	if err := make(); err != nil {
		return ProjectChange{}, err
	}
	change, err := e.addVM(NewVMPolicies(be), name)
	if err == nil {
		err = e.Commit()
	}
	if err != nil {
		return ProjectChange{}, &JoinError{name: name, project: e.name(), ref: projectRefArg(e.path), err: err}
	}
	return change, nil
}

// JoinError is a VM that Scuro saved but the project did not take.
type JoinError struct {
	name, project, ref string
	err                error
}

func (e *JoinError) Error() string {
	return fmt.Sprintf("cannot add %s to %s. %s. The VM is saved without a project", e.name, e.project, term.Sentence(term.Tidy(term.ErrText(e.err))))
}

func (e *JoinError) Hint() string {
	return "Correct the problem, then run scuro project add " + e.ref + " " + e.name
}

// RemoveFromProjects removes a VM member from every personal project, as
// project remove does.
func RemoveFromProjects(name string) ([]string, []string) {
	return editProjectsWithVM(name, func(e *projectEdit) { e.remove(name) })
}

func editProjectsWithVM(name string, edit func(*projectEdit)) ([]string, []string) {
	rows, issues := ProjectIndex()
	var changed []string
	for _, r := range rows {
		if !r.IsVMMember(name) {
			continue
		}
		e, err := OpenProjectEdit(r.Path)
		if err == nil {
			edit(e)
			err = e.Commit()
			e.Close()
		}
		if err != nil {
			issues = append(issues, fmt.Sprintf("Cannot update the project %s: %s", r.Name, term.ErrText(err)))
			continue
		}
		changed = append(changed, r.Path)
	}
	return changed, issues
}

// ProjectProblems are short notes, for the dashboard, on each project that
// does not pass its check.
func ProjectProblems(be Backend, paths []string) []string {
	vms := NewVMPolicies(be)
	var out []string
	for _, path := range paths {
		switch r := ReadProjectAt(path, vms); r.Status {
		case AccessPass:
		case AccessFail:
			out = append(out, "The check of project "+r.Name+" fails")
		default:
			out = append(out, "The check of project "+r.Name+" is incomplete")
		}
	}
	return out
}

// AfterVMRemove removes a VM from the personal projects, for the dashboard.
func AfterVMRemove(be Backend, name string) ([]string, []string) {
	changed, issues := RemoveFromProjects(name)
	return projectNames(changed), append(issues, ProjectProblems(be, changed)...)
}

func projectNames(paths []string) []string {
	var out []string
	for _, p := range paths {
		out = append(out, ProjectName(p))
	}
	return out
}
