package dashboard

import (
	"errors"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// Local operations of the New VM form. a.Req is the save request, with one
// of these in place of its op: opNewVM saves the VM, and opNewVMStart also
// starts it. a.Argv is the policy file to export, if any, and a.Project
// the project the VM joins.
const (
	opNewVM      = "dashboard-new-vm"
	opNewVMStart = "dashboard-new-vm-start"
)

// errRefused marks a save the daemon answered with an error: the answer is
// shown as it is.
var errRefused = errors.New("the daemon refused the request")

// runNewVM saves a new VM in the order scuro create uses: the save, then
// the project, then a start of the saved definition. A step that fails
// stops the steps after it, and the result says what was done. A start
// that attaches a kept vault saves and starts in one step, as create
// -start -reuse-vault does, since the vault is attached only by a start
// that works. The policy file is exported once the VM is saved: a file
// that cannot be written is reported on its own and changes nothing else.
// The result reads as the daemon request that the last step sent: OpStart
// once the VM started, OpCreate when it is saved and stopped.
func runNewVM(be app.Backend, a app.DashAction) dashResult {
	start := a.Req.Op == opNewVMStart
	req := a.Req
	req.Op = helperipc.OpCreate
	oneStep := start && req.ReuseVault
	if oneStep {
		req.Op = helperipc.OpStart
	}
	r := dashResult{act: a, resp: &helperipc.Response{}}
	r.act.Req.Op = req.Op
	p, err := policy.Parse([]byte(req.Policy))
	if err != nil {
		r.err = err
		return r
	}
	name := p.Name
	r.target = name
	// Each step's outcome, for the record in Activity: Skipped until done.
	stepSave, stepJoin, stepWrite, stepStart := -1, -1, -1, -1
	addStep := func(name string) int {
		r.steps = append(r.steps, recStep{name: name, result: resSkipped})
		return len(r.steps) - 1
	}
	if oneStep {
		stepSave = addStep("Save and Start VM")
	} else {
		stepSave = addStep("Save VM")
	}
	if a.Project != "" {
		stepJoin = addStep("Join Project")
	}
	if len(a.Argv) > 0 {
		stepWrite = addStep("Write Policy File")
	}
	if start && !oneStep {
		stepStart = addStep("Start VM")
	}
	set := func(i int, result string, why error) {
		if i >= 0 {
			r.steps[i].result = result
			if why != nil {
				r.steps[i].why = term.Sentence(term.Clean(term.ErrText(why)))
			}
		}
	}
	var saved *helperipc.Response
	called := false // the project can refuse before the save is sent
	save := func() error {
		called = true
		resp, err := be(req)
		if err != nil {
			return err
		}
		if resp.Error != "" {
			r.resp = resp
			return errRefused
		}
		saved = resp
		return nil
	}
	var joinErr error
	if a.Project == "" {
		err = save()
	} else {
		var change app.ProjectChange
		change, err = app.JoinProject(be, a.Project, name, save)
		forgetProjectIndex()
		if err == nil {
			r.projectIssues = app.ProjectProblems(be, []string{change.Path})
		}
	}
	switch {
	case errors.Is(err, errRefused):
		set(stepSave, resFailed, errors.New(r.resp.Error))
		return r // shown as the daemon's answer
	case saved == nil && !called:
		set(stepJoin, resFailed, err)
		r.err = err // nothing was saved
		return r
	case saved == nil && unanswered(err):
		// Sent, and no answer came: the VM may be saved. Nothing after it
		// was tried, and nothing is retried.
		set(stepSave, resUnknown, err)
		r.err = errors.New("The reply was lost: " + term.Clean(term.ErrText(err)) + ". Whether " + app.LabelAndHost(req.Label, name) +
			" was saved is not known. Check Machines before trying again")
		return r
	case saved == nil:
		set(stepSave, resFailed, err)
		r.err = err // nothing was saved
		return r
	case err != nil:
		set(stepSave, resCompleted, nil)
		set(stepJoin, resFailed, err)
		joinErr = err // saved, but the project does not list it
	default:
		set(stepSave, resCompleted, nil)
		set(stepJoin, resCompleted, nil)
	}
	r.resp = saved
	if len(a.Argv) > 0 {
		if _, err := runPolicyWrite(a.Argv); err != nil {
			set(stepWrite, resFailed, err)
			r.projectIssues = append(r.projectIssues, "The policy file was not written: "+term.Clean(err.Error()))
		} else {
			set(stepWrite, resCompleted, nil)
		}
	}
	shown := app.LabelAndHost(req.Label, name)
	if joinErr != nil {
		msg := term.Sentence(term.Clean(term.ErrText(joinErr)))
		switch {
		case oneStep:
			msg += ". It is running"
		case start:
			msg += ". It was not started"
		}
		r.err = errors.New(msg)
		return r
	}
	if !start || oneStep {
		return r
	}
	resp, outcome, err := app.BootDefinition(be, name, app.SavedDefinition(saved, name))
	if err != nil {
		r.act.Req.Op = helperipc.OpCreate
		set(stepStart, resFailed, err)
		if outcome == app.OutcomeUnknown {
			set(stepStart, resUnknown, err)
			r.err = errors.New("Saved " + shown + ". Whether it started is not known: " + term.Clean(term.ErrText(err)) + ". Check Machines before starting it again")
		} else {
			r.err = errors.New("Saved " + shown + ", stopped. The start failed: " + term.Clean(term.ErrText(err)))
		}
		return r
	}
	set(stepStart, resCompleted, nil)
	r.act.Req.Op, r.resp = helperipc.OpStart, resp
	return r
}
