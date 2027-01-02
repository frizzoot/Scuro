package dashboard

import (
	"errors"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

const opProjectDelete = "dashboard-project-delete"

// reviewProjectDeletion asks about deleting the project r with what goes,
// its directory and files, and what stays: every VM, policy and route. The
// deletion goes ahead only if the review read again then is the same.
func (m *dashModel) reviewProjectDeletion(r app.ProjectResult) {
	if !m.mayChange() {
		return
	}
	if !app.IsPersonalProject(r.Path) {
		m.say("Only a personal project can be deleted. To stop using a directory as a project, delete its scuro.json file", true)
		return
	}
	rv := app.ReviewProjectDeletion(r)
	info := reviewLines(rv.Rows())
	if rv.Problem != "" {
		info = append(info, "Warning: The project file cannot be read: "+term.Clean(rv.Problem))
	}
	if rv.ListProblem != "" {
		info = append(info, "Warning: The project directory cannot be listed: "+term.Clean(rv.ListProblem))
	}
	name := term.Clean(rv.Name)
	items := []menuItem{
		{label: "Cancel", note: "Keep the Project"},
		{label: "Delete Project", note: "Delete the project file. VMs, policies and other files stay", danger: true},
	}
	base := rv.Base()
	m.askMenuInfo("Delete the project "+name+"?", info, items, 0, modeView, func(i int) *app.DashAction {
		if items[i].label != "Delete Project" {
			return nil
		}
		return m.start(&app.DashAction{Local: true, Req: helperipc.Request{Op: opProjectDelete, Name: r.Path},
			Argv: []string{base}, Busy: "Deleting " + name, Done: "Deleted the project " + name + ". No VM or policy was changed"})
	})
}

// runProjectDelete deletes a project by what its question showed.
func runProjectDelete(be app.Backend, a app.DashAction) dashResult {
	d, err := app.DeleteProject(be, a.Req.Name, a.Argv[0])
	if errors.Is(err, app.ErrProjectChanged) {
		err = errors.New("The project changed while the question was open. Nothing was deleted. Press d to see the new review")
	}
	if err == nil && !d.FolderGone {
		a.Done += ". Its directory stays with the other files"
	}
	forgetProjectIndex()
	return dashResult{act: a, resp: &helperipc.Response{}, err: err}
}
