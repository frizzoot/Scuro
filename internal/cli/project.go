package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"scuro/internal/app"
	"scuro/internal/policy"
	"scuro/internal/term"
)

func projectCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageOf("project"))
		return 2
	}
	return projectManage(app.DaemonCall, args, stdout, stderr)
}

// projectInit saves scuro.json in dir. Its members are the policy files of
// the directory, and its record is the access they give.
func projectInit(dir string, files []string, preview bool, stdout, stderr io.Writer) int {
	root, err := os.OpenRoot(dir)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	defer root.Close()
	if _, err := root.Lstat(app.ProjectFile); err == nil {
		term.UIErr(stderr, "Cannot create the project. This directory already has scuro.json")
		return 1
	} else if !errors.Is(err, os.ErrNotExist) {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	p, blocked, err := draftProject(root, files)
	if err != nil {
		msg, hint := errHint(err)
		term.UIErr(stderr, msg, hint)
		return 2
	}
	data, err := app.ProjectJSON(p)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	if preview {
		stdout.Write(data)
		return 0
	}
	if err := app.WriteProjectFileNew(root, app.ProjectFile, data); err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	abs, _ := filepath.Abs(filepath.Join(dir, app.ProjectFile))
	term.UIOK(stdout, "Created %s", term.Clean(app.HomeShort(abs)))
	writeNoteRows(stdout, recordRows(p))
	warnBlocked(stderr, blocked)
	return 0
}

// draftProject reads the policy files of the directory, or the files named,
// and records the access they give. Routes that do not work are returned,
// not recorded.
func draftProject(root *os.Root, files []string) (*policy.Project, []app.RouteCheck, error) {
	const hint = "List the policy files, for example: scuro project init web.json db.json"
	if len(files) == 0 {
		base := "."
		if fi, err := root.Stat("policies"); err == nil && fi.IsDir() {
			base = "policies"
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, nil, err
		}
		entries, err := fs.ReadDir(root.FS(), base)
		if err != nil {
			return nil, nil, err
		}
		for _, e := range entries {
			if !e.IsDir() && e.Name() != app.ProjectFile && !strings.HasPrefix(e.Name(), ".") && strings.HasSuffix(e.Name(), ".json") {
				files = append(files, filepath.Join(base, e.Name()))
			}
		}
	}
	if len(files) == 0 || len(files) > policy.MaxProjectMembers {
		return nil, nil, &app.HintError{Msg: fmt.Sprintf("A project directory needs 1 to %d policy files", policy.MaxProjectMembers), Hint: hint}
	}
	p := &policy.Project{Version: 1, Members: []policy.ProjectMember{}, Routes: []policy.ProjectRoute{}, HostExec: []string{}}
	var ends []app.PolicyEnd
	sources := map[string]string{}
	for _, file := range files {
		file = filepath.Clean(file)
		if !policy.ValidProjectPath(file) || file == app.ProjectFile {
			return nil, nil, &app.HintError{Msg: fmt.Sprintf("Use a policy file inside this directory instead of %q", file), Hint: hint}
		}
		end, _, err := app.ProjectPolicy(root, file)
		if err != nil {
			return nil, nil, &app.HintError{Msg: term.ErrText(err), Hint: hint}
		}
		if other, ok := sources[end.VM]; ok {
			return nil, nil, &app.HintError{Msg: fmt.Sprintf("%s and %s both name %s", other, file, end.VM), Hint: hint}
		}
		sources[end.VM] = file
		ends = append(ends, end)
		p.Members = append(p.Members, policy.ProjectMember{Name: end.VM, File: file})
	}
	blocked := recordAll(p, ends)
	app.SortProject(p)
	return p, blocked, nil
}

// recordAll makes the record of p the access that ends give: every route
// that works, and the members that allow host commands. It returns the
// routes that do not work.
func recordAll(p *policy.Project, ends []app.PolicyEnd) []app.RouteCheck {
	open, blocked := app.OpenRoutes(p, ends)
	p.Routes = open
	p.HostExec = []string{}
	for _, e := range ends {
		if e.Pol.Network.HostExec {
			p.HostExec = append(p.HostExec, e.VM)
		}
	}
	return blocked
}

// recordRows are the routes and host commands that a project records, one
// fact in each row.
func recordRows(p *policy.Project) [][2]string {
	var rows [][2]string
	for _, r := range p.Routes {
		rows = append(rows, [2]string{"Route", app.RouteText(r)})
	}
	if len(p.Routes) == 0 {
		rows = append(rows, [2]string{"Routes", "None"})
	}
	for _, n := range p.HostExec {
		rows = append(rows, [2]string{"Host Exec", "On for " + n})
	}
	return rows
}

// warnBlocked tells which routes do not work. They are never recorded.
func warnBlocked(stderr io.Writer, blocked []app.RouteCheck) {
	for _, row := range blocked {
		term.UIWarn(stderr, "The route from %s to %s on port %d does not work: %s", row.From, row.To, row.Port, row.Note)
	}
}
