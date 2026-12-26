package cli

import (
	"errors"
	"io"
	"slices"

	"scuro/internal/app"
	"scuro/internal/term"
)

// reportProjects checks each project after a change elsewhere and warns
// about each one that does not pass.
func reportProjects(be app.Backend, stderr io.Writer, paths, issues []string) {
	vms := app.NewVMPolicies(be)
	for _, path := range paths {
		warnCheck(stderr, app.ReadProjectAt(path, vms))
	}
	for _, issue := range issues {
		term.UIWarn(stderr, "%s", issue)
	}
}

// checkProjectsWithVM checks the personal projects that have name as a
// member, after a change to its policy.
func checkProjectsWithVM(be app.Backend, stderr io.Writer, name string) {
	rows, _ := app.ProjectIndex()
	var paths []string
	for _, r := range rows {
		if r.IsVMMember(name) {
			paths = append(paths, r.Path)
		}
	}
	reportProjects(be, stderr, paths, nil)
}

// warnCheck tells that a project's check does not pass, and why.
func warnCheck(w io.Writer, r app.ProjectResult) {
	switch r.Status {
	case app.AccessPass:
		return
	case app.AccessFail:
		term.UIWarn(w, "The check of project %s fails", r.Name)
	default:
		term.UIWarn(w, "The check of project %s is incomplete", r.Name)
	}
	for _, n := range r.Notes() {
		term.UINote(w, "%s", n)
	}
}

// errShown is a failure that was already reported to the user.
var errShown = errors.New("reported")

// saveInProject saves a new VM with save, which reports its own failure,
// inside the project ref. saved prints the result of saving: it is printed
// even when the VM could not join the project, before that error.
func saveInProject(be app.Backend, ref, name string, save func() bool, saved func(), stderr io.Writer) (app.ProjectChange, joinOutcome) {
	change, err := app.JoinProject(be, ref, name, func() error {
		if !save() {
			return errShown
		}
		return nil
	})
	var join *app.JoinError
	switch {
	case errors.Is(err, errShown):
		return change, notSaved
	case errors.As(err, &join):
		saved()
		term.UIErr(stderr, join.Error(), join.Hint())
		return change, savedOnly
	case err != nil:
		msg, hint := errHint(err)
		term.UIErr(stderr, msg, hint)
		return change, notSaved
	}
	saved()
	return change, joined
}

// joinOutcome is how far a save into a project got.
type joinOutcome int

const (
	notSaved  joinOutcome = iota // nothing was saved
	savedOnly                    // saved, but the project does not list it
	joined                       // saved and in the project
)

// writeJoined prints that a VM joined a project, what the project now
// lists for it, and the project's check.
func writeJoined(be app.Backend, stdout, stderr io.Writer, change app.ProjectChange) {
	term.UIOK(stdout, "Added %s to %s", change.Name, term.Clean(change.Project))
	writeChecked(be, stdout, stderr, change)
}

// writeChecked prints the rows of a change and the check of the project
// after it. The check names any route that does not work.
func writeChecked(be app.Backend, stdout, stderr io.Writer, change app.ProjectChange) {
	r := app.ReadProject(change.Path, be)
	writeNoteRows(stdout, append(change.Rows(), [2]string{"Check", r.Status}))
	warnCheck(stderr, r)
}

// removedFromProjects removes a VM from the personal projects after the VM
// was removed, and checks them. A problem in shown was reported already.
func removedFromProjects(be app.Backend, stdout, stderr io.Writer, name string, shown []string) {
	changed, issues := app.RemoveFromProjects(name)
	for _, path := range changed {
		term.UINote(stdout, "Removed it from the project %s", app.ProjectName(path))
	}
	issues = slices.DeleteFunc(issues, func(i string) bool { return slices.Contains(shown, i) })
	reportProjects(be, stderr, changed, issues)
}
