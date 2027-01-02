package dashboard

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

const (
	opProjects      = "dashboard-projects"
	opProjectCreate = "dashboard-project-create"
)

func runProjectAction(be app.Backend, a app.DashAction) dashResult {
	r := dashResult{act: a, resp: &helperipc.Response{}}
	switch {
	case a.Req.Op == opProjectCreate:
		r.path, r.err = app.CreateEmptyProject(a.Req.Name)
		forgetProjectIndex()
	case a.Req.Name != "":
		r.projects = []app.ProjectResult{app.ReadProject(a.Req.Name, be)}
	default:
		r.projects, r.projectIssues = app.ScanProjects(be)
	}
	return r
}

func (m *dashModel) setProjects(r dashResult) {
	if m.checks == nil {
		m.checks = map[string]projectCheck{}
	}
	now := m.clockNow()
	if path := r.act.Req.Name; path != "" {
		if len(r.projects) != 1 {
			return
		}
		p := r.projects[0]
		m.checks[path], m.checks[p.Path] = projectCheck{p, now}, projectCheck{p, now}
		if path == m.projectPath {
			m.projectDetail = &r.projects[0]
			m.keepOpened(p)
		}
		// Every read of a known project, its page open or not, replaces
		// what Home knows of its members. A read that failed keeps them,
		// and the failed check says they may be out of date.
		if p.Problem == "" {
			for _, list := range [][]app.ProjectResult{m.homeIndex, m.opened} {
				for i := range list {
					if list[i].Path == p.Path {
						list[i] = p
					}
				}
			}
		}
		return
	}
	for _, p := range r.projects {
		m.checks[p.Path] = projectCheck{p, now}
	}
	paths := func() []string { return keysOf(m.projects, func(p app.ProjectResult) string { return p.Path }) }
	sel := &m.viewSel[viewProjects]
	key := keyAt(paths(), *sel)
	m.projects, m.projectIssues = r.projects, r.projectIssues
	*sel, _ = reselect(paths(), key, *sel)
}

// keepOpened keeps a project opened by its directory for the session, when the
// index does not list it, so Home can select it too. One that could not be
// read is not kept.
func (m *dashModel) keepOpened(p app.ProjectResult) {
	if p.Problem != "" || slices.ContainsFunc(m.homeIndex, func(q app.ProjectResult) bool { return q.Path == p.Path }) {
		return
	}
	if i := slices.IndexFunc(m.opened, func(q app.ProjectResult) bool { return q.Path == p.Path }); i >= 0 {
		m.opened[i] = p
		return
	}
	m.opened = append(m.opened, p)
}

func (m *dashModel) openProject(path string) *app.DashAction {
	m.projectPath, m.projectDetail, m.projectTop = path, nil, 0
	return m.viewAction(viewProjects)
}

// projectInputPath is a directory or file the user typed. A bare word is a
// directory here, never the personal project of that name.
func projectInputPath(input string) string {
	if input == "~" || strings.HasPrefix(input, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, strings.TrimPrefix(input[1:], "/"))
		}
	}
	if input != "" && !filepath.IsAbs(input) {
		return "./" + input
	}
	return input
}

func (m *dashModel) projectKey(k dashKey) *app.DashAction {
	if m.projectPath != "" && (k.code == keyEsc || k.code == keyRune && k.r == 'q') {
		return m.openProject("")
	}
	k, handled, act := m.globalKey(k)
	if handled {
		return act
	}
	if k.code == keyRune && k.r == 'r' {
		return m.viewAction(viewProjects)
	}
	if k.code == keyRune && k.r == 'p' {
		if m.projectPath == "" {
			return m.chooseScope()
		}
		// Use Project: Home shows this project, from Inventory. Its
		// members are known once it is read.
		p := m.projectDetail
		if p == nil {
			m.say("The project is not read yet", true)
			return nil
		}
		m.keepOpened(*p)
		if !slices.ContainsFunc(append(slices.Clone(m.homeIndex), m.opened...), func(q app.ProjectResult) bool { return q.Path == p.Path }) {
			m.say("The project cannot be read. Home shows only projects it can read", true)
			return nil
		}
		m.setScope(homeScope{p.Path, p.Name})
		m.backStack = nil
		return m.gotoSection(screenHome, sectionIndex(screenHome, "Inventory"))
	}
	if m.projectPath != "" {
		if k.code == keyRune && strings.ContainsRune("anAcxdRD", k.r) {
			return m.editProject(k.r)
		}
		switch k.code {
		case keyUp:
			m.projectTop = max(0, m.projectTop-1)
		case keyDown:
			m.projectTop++
		case keyPgUp:
			m.projectTop = max(0, m.projectTop-10)
		case keyPgDn:
			m.projectTop += 10
		case keyHome:
			m.projectTop = 0
		}
		return nil
	}
	sel := &m.viewSel[viewProjects]
	switch k.code {
	case keyUp, keyDown, keyPgUp, keyPgDn, keyHome, keyEnd:
		moveSel(sel, len(m.projects), k.code)
	case keyEnter:
		if *sel >= 0 && *sel < len(m.projects) {
			return m.openProject(m.projects[*sel].Path)
		}
	case keyRune:
		switch k.r {
		case 'o':
			m.askText("Project directory or file:", modeView, func(path string) *app.DashAction {
				if path == "" {
					m.say("Enter a directory or project file", true)
					return nil
				}
				return m.openProject(projectInputPath(path))
			})
		case 'n':
			if m.mayChange() {
				m.newProject()
			}
		case 'd':
			if *sel >= 0 && *sel < len(m.projects) {
				m.reviewProjectDeletion(m.projects[*sel])
			}
		}
	}
	return nil
}

// newProject asks for a name and creates an empty project. VMs are added
// to it afterwards.
func (m *dashModel) newProject() {
	m.askText("New project name:", modeView, func(name string) *app.DashAction {
		if !policy.ValidName(name) {
			m.say("Start with a letter. Use lowercase letters, digits and hyphens", true)
			return nil
		}
		return m.start(&app.DashAction{Req: helperipc.Request{Op: opProjectCreate, Name: name}, Local: true, Busy: "Creating " + name, Done: "Created the project " + name})
	})
}

func (m *dashModel) projectScreen(w, room int) []string {
	if m.projectPath != "" && m.projectDetail != nil {
		return m.projectPage(w, room)
	}
	var lines []string
	add := m.pageAdder(w, &lines)
	if m.projectPath != "" || m.projects == nil {
		add(m.loading(), term.AnsiDim)
		return lines
	}
	if len(m.projectIssues) > 0 {
		add(term.Clean(m.projectIssues[0]), term.AnsiYellow)
	}
	if len(m.projects) == 0 {
		add("No projects. A project groups VMs and lists which of them may reach each other.", term.AnsiDim)
		if !m.readOnly {
			add("Press n to create one.", term.AnsiDim)
		}
		return lines
	}
	var cells [][]tcell
	for _, p := range m.projects {
		detail := ""
		if p.Status != "Pass" {
			detail = p.Summary()
		}
		cells = append(cells, []tcell{{term.Clean(p.Name), term.AnsiBold}, {p.Status, app.ResultStyle(p.Status)},
			{fmt.Sprint(len(p.Members)), ""}, {fmt.Sprint(p.Routes), ""}, {detail, term.AnsiDim}})
	}
	cols := []tcol{{head: "PROJECT", mid: true}, {head: "CHECK"}, {head: "MEMBERS", drop: 2}, {head: "ROUTES", drop: 3}, {head: "DETAILS", drop: 1, last: true}}
	return append(lines, m.table(cols, cells, m.viewSel[viewProjects], w, max(1, room-len(lines)))...)
}

// projectPage draws an open project as one page: the check, what to fix,
// the members and the routes between them.
func (m *dashModel) projectPage(w, room int) []string {
	p := m.projectDetail
	pg := &detailPage{m: m, w: w}
	pg.lines = append(pg.lines, m.titleLine("PROJECT "+term.Clean(p.Name), "", w), "")
	row := func(label, value, style, note string) {
		segs := []seg{{fmt.Sprintf(" %-9s ", label), term.AnsiDim}, {value, style}}
		if note != "" {
			segs = append(segs, seg{"  " + term.Clean(note), term.AnsiDim})
		}
		pg.lines = append(pg.lines, m.fit(ellipsis(segs, w), w, false, ""))
	}
	row("Check", p.Status, app.ResultStyle(p.Status), p.Summary())
	if p.Problem == "" {
		members, routes := m.memberCounts(p), "None"
		if p.Routes > 0 {
			routes = fmt.Sprintf("%d listed", p.Routes)
		}
		row("Members", members, "", "")
		row("Routes", routes, "", "")
	}
	row("Directory", term.Clean(app.HomeShort(filepath.Dir(p.Path))), term.AnsiDim, "")

	if notes := p.Notes(); len(notes) > 0 && len(p.Members) > 0 || p.Problem != "" {
		pg.gap()
		pg.lines = append(pg.lines, m.table([]tcol{{head: "PROBLEMS", last: true}}, nil, -1, w, 2)...)
		// The notes start with the members whose policy cannot be read: the
		// check is incomplete there. Then come the rules that failed.
		unread := 0
		for _, f := range p.Members {
			if f.Problem != "" {
				unread++
			}
		}
		for i, n := range notes {
			style := term.AnsiRed
			if i < unread && p.Problem == "" {
				style = term.AnsiYellow
			}
			pg.text(n, style)
		}
		if p.Status == "Fail" && p.CanAccept() && !m.readOnly {
			pg.text("Press A to review the changes that make the project match the policies.", term.AnsiDim)
		}
	}
	if p.Problem != "" {
		return m.pageWindow(pg.lines, room, w, &m.projectTop)
	}

	if len(p.Members) == 0 {
		hint := "None"
		if !m.readOnly {
			hint = "None yet. Press n for a new VM, or a to add a saved VM."
		}
		pg.table([]tcol{{head: "MEMBERS", last: true}}, [][]tcell{{{hint, term.AnsiDim}}})
	} else {
		vms := slices.ContainsFunc(p.Members, func(f app.MemberState) bool { return f.Kind != "file" })
		var rows [][]tcell
		for _, f := range p.Members {
			state, stateStyle := m.memberState(f)
			policyStyle := term.AnsiDim
			if f.Problem != "" {
				policyStyle = term.AnsiYellow
			}
			exec, execStyle := "-", term.AnsiDim
			for _, c := range p.Checks {
				if c.IsHostExec() && c.To == f.Name {
					exec, execStyle = c.Found, ""
					switch {
					case c.Result != "Pass":
						execStyle = app.ResultStyle(c.Result)
					case c.Found == "Off":
						execStyle = term.AnsiDim
					}
				}
			}
			row := []tcell{{term.Clean(f.Name), term.AnsiBold}, {f.KindLabel(), ""}, {state, stateStyle}, {exec, execStyle}, {term.Clean(f.PolicyLabel()), policyStyle}}
			if !vms {
				row = slices.Delete(row, 2, 3) // a directory of policy files has no state
			}
			rows = append(rows, row)
		}
		cols := []tcol{{head: "MEMBERS", mid: true}, {head: "TYPE", drop: 3}, {head: "STATE"}, {head: "HOST EXEC", drop: 2}, {head: "POLICY", drop: 1, last: true}}
		if !vms {
			cols = slices.Delete(cols, 2, 3)
		}
		pg.table(cols, rows)
	}

	var rows [][]tcell
	for _, c := range p.Checks {
		if c.IsHostExec() {
			continue
		}
		listed, listedStyle := "Yes", ""
		if !c.Listed {
			listed, listedStyle = "No", term.AnsiDim
		}
		rows = append(rows, []tcell{{term.Clean(c.From) + " → " + term.Clean(c.To), term.AnsiBold}, {fmt.Sprint(c.Port), ""},
			{listed, listedStyle}, {c.Found, foundStyle(c.Found)}, {c.Result, app.ResultStyle(c.Result)}, {term.Clean(c.Detail()), term.AnsiDim}})
	}
	if len(rows) == 0 {
		hint := "None"
		if len(p.Members) > 1 && !m.readOnly {
			hint = "None. Press c to let one member reach another."
		}
		pg.table([]tcol{{head: "ROUTES", last: true}}, [][]tcell{{{hint, term.AnsiDim}}})
	} else {
		pg.table([]tcol{{head: "ROUTES", mid: true}, {head: "PORT"}, {head: "LISTED", drop: 3}, {head: "POLICIES", drop: 2},
			{head: "RESULT"}, {head: "DETAILS", drop: 1, last: true}}, rows)
	}
	return m.pageWindow(pg.lines, room, w, &m.projectTop)
}

// projectEditKeys are the keys that change the open project, for the key
// line: only those that fit what the project holds now. Accept comes first
// when it would make a failed check pass.
func (m *dashModel) projectEditKeys() []hk {
	k := func(prio int, text string) hk { return hk{text: text, prio: prio} }
	ks := func(prio int, text, short string) hk { return hk{text: text, short: short, prio: prio} }
	keys := []hk{k(0, "n New VM"), k(0, "a Add VM")}
	p := m.projectDetail
	if p == nil {
		return keys
	}
	if len(p.Members) > 1 {
		keys = append(keys, k(0, "c Connect"))
	}
	if len(m.disconnectCandidates("")) > 0 {
		keys = append(keys, k(1, "x Disconnect"))
	}
	if p.Status == "Fail" && p.CanAccept() {
		keys = append(keys, ks(0, "A Review Project Changes", "A Review"))
	}
	if len(p.Members) > 0 {
		keys = append(keys, ks(1, "d Remove Member", "d Remove"))
	}
	if app.IsPersonalProject(p.Path) {
		keys = append(keys, k(2, "R Rename"), k(2, "D Delete Project"))
	}
	return keys
}

// memberState is the state of a VM member as the VM list has it: "-" until
// a list of every saved VM was read, and "Missing" only when such a list
// lacks the VM and its policy cannot be read.
func (m *dashModel) memberState(f app.MemberState) (string, string) {
	if f.Kind == "file" || !m.loaded || !m.listFull || m.listErr != "" {
		return "-", term.AnsiDim
	}
	for _, v := range m.allVMs {
		if v.Name == f.Name {
			return app.Shown(app.State(v)), app.StateStyle(v)
		}
	}
	if f.Problem != "" {
		return "Missing", term.AnsiYellow
	}
	return "-", term.AnsiDim // a VM the list does not show, such as another user's
}

// memberCounts says how many members run, are stopped or are files:
// "2 running, 1 stopped", or "None".
func (m *dashModel) memberCounts(p *app.ProjectResult) string {
	counts := map[string]int{}
	var order []string
	for _, f := range p.Members {
		state, _ := m.memberState(f)
		switch {
		case f.Kind == "file":
			state = "file"
		case state == "-": // the VM list is not read yet
			state = "vm"
		}
		state = strings.ToLower(state)
		if counts[state] == 0 {
			order = append(order, state)
		}
		counts[state]++
	}
	rank := map[string]int{"vm": 0, "running": 1, "paused": 2, "stopped": 3, "missing": 4, "file": 5}
	slices.SortFunc(order, func(a, b string) int { return rank[a] - rank[b] })
	if len(order) == 0 {
		return "None"
	}
	var parts []string
	for _, s := range order {
		word := s
		switch s {
		case "file":
			word = term.Plural(counts[s], "policy file", "policy files")
		case "vm":
			word = term.Plural(counts[s], "VM", "VMs")
		}
		parts = append(parts, fmt.Sprintf("%d %s", counts[s], word))
	}
	return strings.Join(parts, ", ")
}

// foundStyle colours what the policies give a route, as on the Network
// screen: agreed cyan, one-sided or unknown yellow, nothing red.
func foundStyle(found string) string {
	switch found {
	case app.CheckAgreed, app.StatusRemote, "Outside":
		return term.AnsiCyan
	case app.StatusBlocked, app.CheckUnknown:
		return term.AnsiYellow
	}
	return term.AnsiRed
}
