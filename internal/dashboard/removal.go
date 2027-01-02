package dashboard

import (
	"fmt"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// The removal of a saved VM is asked about with the review of what it takes
// away and what it keeps, read just before, as scuro rm shows it. The
// removal goes ahead only if the review read again then is the same.
const (
	opRemovalReview = "dashboard-removal-review" // read what removing a saved VM takes away and keeps
	opPolicyKeep    = "dashboard-policy-keep"    // save a VM's policy before its removal
)

// reviewRemoval asks for the review of removing v. The question opens when
// it comes back, on the screen it was asked from.
func (m *dashModel) reviewRemoval(v helperipc.VMInfo) *app.DashAction {
	if !m.mayChange() {
		return nil
	}
	m.removeBack, m.removeTgt = m.vmBack(), app.Target{Name: v.Name, State: app.State(v), Pid: v.PID}
	return &app.DashAction{Req: helperipc.Request{Op: opRemovalReview, Name: v.Name}, Local: true}
}

// reviewedRows are the rows of a review, as the removal action carries
// them to be compared with the review read again.
func reviewedRows(rows [][2]string) []string {
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, r[0]+"\x00"+r[1])
	}
	return out
}

// reviewLines are rows as lines of the text above a question's choices,
// which wraps them.
func reviewLines(rows [][2]string) []string {
	lines := make([]string, 0, len(rows))
	for _, r := range rows {
		lines = append(lines, r[0]+": "+term.Clean(r[1]))
	}
	return lines
}

// removalQuestion shows the review as the question: Cancel first, Save
// Policy when a vault or disk stays, and Remove in red.
func (m *dashModel) removalQuestion(r dashResult) {
	if r.err != nil || r.removal == nil {
		m.say("Cannot read what the removal keeps. Nothing was removed", true)
		return
	}
	rv := *r.removal
	if m.mode != m.removeBack && m.mode != modeMenu {
		return // the screen changed meanwhile: ask only when asked again
	}
	if rv.State == "" && !rv.VMsUnknown {
		m.mode = m.removeBack
		m.say("No saved VM has the hostname "+rv.Name+". Nothing was removed", true)
		return
	}
	info := reviewLines(rv.Rows())
	for _, issue := range rv.ProjectIssues {
		info = append(info, "Warning: "+term.Clean(issue))
	}
	items := []menuItem{{label: "Cancel", note: "Keep the VM"}}
	if rv.KeepsStorage() {
		info = append(info, "", "The policy goes with the VM. Save Policy keeps a copy, for a new VM with the hostname "+rv.Name+" that attaches the kept storage.")
		items = append(items, menuItem{label: "Save Policy", note: "Write " + rv.Name + ".json to the policy directory, then ask again"})
	}
	items = append(items, menuItem{label: "Remove", note: "Remove the VM and Its Policy", danger: true})
	reviewed := reviewedRows(rv.Rows())
	m.askMenuInfo("Remove "+app.LabelAndHost(rv.Label, rv.Name)+"?", info, items, 0, m.removeBack, func(i int) *app.DashAction {
		switch items[i].label {
		case "Save Policy":
			return m.start(&app.DashAction{Req: helperipc.Request{Op: opPolicyKeep, Name: rv.Name}, Local: true,
				Busy: "saving the policy of " + rv.Name, Done: "Saved the policy of " + rv.Name})
		case "Remove":
			a, _ := app.ChangeRemoveLabeled(rv.Name, rv.Label).Dash()
			a.Local, a.Argv, a.Tgt = true, reviewed, m.removeTgt
			a.Req.ExpectedDefinition = rv.Definition
			return m.start(&a)
		}
		return nil
	})
}

// policyKept is the result of Save Policy: it says where the file went,
// or why it did not, and asks about the removal again.
func (m *dashModel) policyKept(r dashResult) *app.DashAction {
	m.busy = ""
	if r.err != nil {
		m.say("Cannot save the policy of "+r.act.Req.Name+": "+term.Clean(r.err.Error())+". Nothing was removed", true)
	} else {
		m.say(fmt.Sprintf("Saved the policy of %s as %s", r.act.Req.Name, term.Clean(r.path)), false)
	}
	return &app.DashAction{Req: helperipc.Request{Op: opRemovalReview, Name: r.act.Req.Name}, Local: true}
}
