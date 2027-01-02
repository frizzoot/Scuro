package dashboard

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

const (
	opProjectVMs        = "dashboard-project-vms"
	opProjectAdd        = "dashboard-project-add"
	opProjectRemove     = "dashboard-project-remove"
	opProjectRename     = "dashboard-project-rename"
	opProjectChoices    = "dashboard-project-choices"
	opProjectAcceptPlan = "dashboard-project-accept-plan"
	opProjectAccept     = "dashboard-project-accept"
	opProjectConnect    = "dashboard-project-connect"
	opProjectDisconnect = "dashboard-project-disconnect"
)

// projectIndex is app.ProjectIndex, read at most every ten seconds: the VM
// detail screen asks for it with each refresh.
var projectIndex = struct {
	sync.Mutex
	at     time.Time
	rows   []app.ProjectResult
	issues []string
}{}

func cachedProjectIndex() ([]app.ProjectResult, []string) {
	projectIndex.Lock()
	defer projectIndex.Unlock()
	if time.Since(projectIndex.at) > 10*time.Second {
		projectIndex.rows, projectIndex.issues = app.ProjectIndex()
		projectIndex.at = time.Now()
	}
	return projectIndex.rows, projectIndex.issues
}

// forgetProjectIndex makes the next read see a change made here at once.
func forgetProjectIndex() {
	projectIndex.Lock()
	projectIndex.at = time.Time{}
	projectIndex.Unlock()
}

func runMembership(be app.Backend, a app.DashAction) dashResult {
	r := dashResult{act: a, resp: &helperipc.Response{}}
	ref, name := a.Req.Name, a.Req.NewName
	var change app.ProjectChange
	switch a.Req.Op {
	case opProjectChoices:
		r.projects, r.projectIssues = app.ProjectIndex()
		return r
	case opProjectVMs:
		r.resp, r.err = be(helperipc.Request{Op: helperipc.OpList, All: true})
		if r.err == nil && r.resp.Error != "" {
			r.err = errors.New(r.resp.Error)
		}
		return r
	case opProjectAcceptPlan:
		change, r.err = app.AcceptProject(be, ref, app.ProjectRun{DryRun: true})
		r.projectIssues, r.base = change.Lines(), change.Base
		return r
	case opProjectAdd:
		change, r.err = app.AddProjectVM(be, ref, name, app.ProjectRun{})
	case opProjectAccept:
		change, r.err = app.AcceptProject(be, ref, app.ProjectRun{Base: a.Argv[0]})
		if r.err == nil && !change.Changed() {
			r.act.Done = "Nothing was changed"
		}
	case opProjectConnect, opProjectDisconnect:
		port, _ := strconv.Atoi(a.Argv[2])
		change, r.err = app.ConnectMembers(be, ref, a.Argv[0], a.Argv[1], port, a.Req.Op == opProjectConnect, app.ProjectRun{})
		if r.err == nil && !change.Changed() {
			r.act.Done = "Nothing was changed"
		}
	case opProjectRemove:
		// Remove only what was reviewed: a change meanwhile asks again.
		rv, err := app.ReadMemberReview(be, ref, name)
		if err == nil && !slices.Equal(reviewedRows(rv.Rows()), a.Argv) {
			err = errors.New("The project or a policy changed while the question was open. Nothing was changed. Press d to see what stays now")
		}
		if r.err = err; err == nil {
			change, r.err = app.RemoveMember(be, ref, name, app.ProjectRun{})
		}
	case opProjectRename:
		r.path, r.err = app.RenameProject(ref, name)
	case helperipc.OpClone:
		r.resp, r.projectIssues, r.err = saveInProject(be, a)
	}
	if r.err == nil && len(change.Blocked) > 0 {
		b := change.Blocked[0]
		r.act.Done += fmt.Sprintf(". The route from %s to %s on port %d does not work: %s", b.From, b.To, b.Port, b.Note)
	}
	forgetProjectIndex()
	return r
}

// cloneHostname asks the daemon for the hostname of a copy when a clone
// has only a label, and names it in the action's result.
func cloneHostname(be app.Backend, a *app.DashAction) error {
	if a.Req.Op != helperipc.OpClone || a.Req.NewName != "" {
		return nil
	}
	name, err := app.NewHostname(be, a.Req.Label, "")
	if err != nil {
		return err
	}
	a.Req.NewName = name
	a.Done += " (" + name + ")"
	return nil
}

// saveInProject sends a request that saves a clone, and adds the VM to the
// project a.Project. A VM that was saved but could not join stays saved:
// the problem is returned as a note.
func saveInProject(be app.Backend, a app.DashAction) (*helperipc.Response, []string, error) {
	if err := cloneHostname(be, &a); err != nil {
		return &helperipc.Response{}, nil, err
	}
	name := a.Req.NewName
	if a.Req.Op != helperipc.OpClone {
		p, err := policy.Parse([]byte(a.Req.Policy))
		if err != nil {
			return &helperipc.Response{}, nil, err
		}
		name = p.Name
	}
	var resp *helperipc.Response
	answered := errors.New("the daemon refused the request")
	change, err := app.JoinProject(be, a.Project, name, func() error {
		var err error
		if resp, err = be(a.Req); err != nil {
			return err
		}
		if resp.Error != "" {
			return answered
		}
		return nil
	})
	switch {
	case errors.Is(err, answered):
		return resp, nil, nil // shown as the answer to any request
	case resp == nil:
		return &helperipc.Response{}, nil, err // nothing was saved
	case err != nil:
		return resp, []string{term.Clean(term.ErrText(err))}, nil
	}
	return resp, app.ProjectProblems(be, []string{change.Path}), nil
}

func (m *dashModel) memberAction(op, name, busy, done string) *app.DashAction {
	return m.start(&app.DashAction{Local: true, Req: helperipc.Request{Op: op, Name: m.projectPath, NewName: name}, Busy: busy, Done: done})
}

// members are the names of the open project's members.
func (m *dashModel) members() []string {
	var out []string
	for _, f := range m.projectDetail.Members {
		out = append(out, f.Name)
	}
	return out
}

func (m *dashModel) editProject(key rune) *app.DashAction {
	if m.projectDetail == nil || !m.mayChange() {
		return nil
	}
	project := term.Clean(m.projectDetail.Name)
	switch key {
	case 'a':
		return m.memberAction(opProjectVMs, "", "Listing machines", "")
	case 'n':
		return m.newVMIn(m.projectPath, m.projectDetail.Name)
	case 'A':
		return m.memberAction(opProjectAcceptPlan, "", "Reading the policies", "")
	case 'c':
		m.connectMembers()
	case 'x':
		m.disconnectMembers("")
	case 'd':
		items := []menuItem{}
		for _, f := range m.projectDetail.Members {
			items = append(items, menuItem{label: f.Name, note: f.KindLabel() + " · " + term.Clean(f.PolicyLabel())})
		}
		if len(items) == 0 {
			m.say("The project has no members", false)
			return nil
		}
		m.askMenu("Remove from "+project, items, 0, modeView, func(i int) *app.DashAction {
			m.reviewMemberRemoval(items[i].label)
			return nil
		})
	case 'D':
		m.reviewProjectDeletion(*m.projectDetail)
	case 'R':
		if !app.IsPersonalProject(m.projectDetail.Path) {
			m.say("Only a personal project can be renamed. Rename its directory instead", true)
			return nil
		}
		m.askText("New project name:", modeView, func(name string) *app.DashAction {
			if !policy.ValidName(name) {
				m.say("Use lowercase letters, digits and hyphens. Start with a letter", true)
				return nil
			}
			return m.memberAction(opProjectRename, name, "Renaming the project", "Renamed the project to "+name)
		})
	}
	return nil
}

// reviewMemberRemoval asks about removing name from the open project with
// what stays allowed: leaving changes no policy. Review Connections opens
// the routes of the member to disconnect first. The removal goes ahead only
// if the review read again then is the same.
func (m *dashModel) reviewMemberRemoval(name string) {
	project := term.Clean(m.projectDetail.Name)
	forgetProjectIndex()
	index, issues := cachedProjectIndex()
	rv := app.ReviewMember(*m.projectDetail, name, index, issues)
	info := append([]string{rv.Summary() + "."}, reviewLines(rv.Rows())...)
	items := []menuItem{{label: "Cancel", note: "Keep " + name + " in the project"}}
	if len(rv.Both)+len(rv.MemberSide) > 0 && len(m.disconnectCandidates(name)) > 0 {
		items = append(items, menuItem{label: "Review Connections", note: "Choose a route of " + name + " to disconnect first. Nothing changes until you confirm one"})
	}
	items = append(items, menuItem{label: "Remove Membership", note: "Keep the VM and Its Policy", danger: true})
	reviewed := reviewedRows(rv.Rows())
	ask := func(title string, items []menuItem, sel int, back dashMode, done func(int) *app.DashAction) {
		m.askMenuInfo(title, info, items, sel, back, done)
	}
	if !rv.Remains() {
		// Nothing stays allowed: the plain question says so in its note.
		items[len(items)-1].note = rv.Summary()
		ask = m.askMenu
	}
	ask("Remove "+name+" from "+project+"?", items, 0, modeView, func(j int) *app.DashAction {
		switch items[j].label {
		case "Review Connections":
			m.disconnectMembers(name)
		case "Remove Membership":
			a := m.memberAction(opProjectRemove, name, "Removing "+name, "Removed "+name+" from "+project)
			if a != nil {
				a.Argv = reviewed
			}
			return a
		}
		return nil
	})
}

// connectMembers asks for the caller, the member it may reach and the
// port, then changes both policies.
func (m *dashModel) connectMembers() {
	names := m.members()
	if len(names) < 2 {
		m.say("A connection needs two members", false)
		return
	}
	project := term.Clean(m.projectDetail.Name)
	menu := func(skip string) []menuItem {
		var items []menuItem
		for _, n := range names {
			if n != skip {
				items = append(items, menuItem{label: n})
			}
		}
		return items
	}
	from := menu("")
	m.askMenu("Connect From", from, 0, modeView, func(i int) *app.DashAction {
		src := from[i].label
		to := menu(src)
		m.askMenu("Let "+src+" Reach", to, 0, modeView, func(j int) *app.DashAction {
			dst := to[j].label
			m.askText("Port on "+dst+":", modeView, func(text string) *app.DashAction {
				port, err := strconv.Atoi(text)
				if err != nil || port < 1 || port > 65535 {
					m.say("Enter a port from 1 to 65535", true)
					return nil
				}
				a := m.memberAction(opProjectConnect, "", "Connecting "+src+" to "+dst,
					fmt.Sprintf("Connected %s to %s on port %d in %s", src, dst, port, project))
				if a != nil {
					a.Argv = []string{src, dst, text}
				}
				return a
			})
			return nil
		})
		return nil
	})
}

// disconnectCandidates are the routes between members that disconnect can
// take away: the listed ones, and those the policies open without the
// project listing them. Failed routes come first.
func (m *dashModel) disconnectCandidates(only string) []menuItem {
	p := m.projectDetail
	if p == nil {
		return nil
	}
	var fail, rest []menuItem
	for _, c := range p.Checks {
		fromIn, toIn := p.IsMember(c.From), p.IsMember(c.To)
		// One member is enough: the end outside the project (a VM of this
		// host, a removed one or one on a paired host) stays as it is. The
		// host is never a member.
		if c.IsHostExec() || c.From == policy.PeerHost || c.To == policy.PeerHost || (!fromIn && !toIn) || (only != "" && c.From != only && c.To != only) {
			continue
		}
		note := "Listed"
		switch {
		case c.Listed:
		case c.Found == app.CheckAgreed:
			note = "Not listed. Both policies allow it"
		case c.Found == app.StatusBlocked:
			note = "Not listed. Only one policy has it"
		case !fromIn || !toIn:
			if c.Found != "Outside" && c.Found != app.StatusRemote {
				continue
			}
			note = "Not listed"
		default:
			continue
		}
		switch {
		case !toIn:
			note += ". Changes " + c.From + " only"
		case !fromIn:
			note += ". Changes " + c.To + " only"
		}
		it := menuItem{label: term.Clean(c.What()), note: note, key: fmt.Sprintf("%s %s %d", c.From, c.To, c.Port)}
		if c.Result == "Fail" {
			fail = append(fail, it)
		} else {
			rest = append(rest, it)
		}
	}
	return append(fail, rest...)
}

// disconnectNote says what a disconnect changes: the policy of each member
// end, the end outside the project left as it is, and the project's entry.
func disconnectNote(p *app.ProjectResult, from, to string) string {
	fromIn, toIn := p.IsMember(from), p.IsMember(to)
	switch {
	case fromIn && toIn:
		return "Remove the route from the policy of " + from + " and " + from + " from the listen rule of " + to
	case fromIn:
		return "Remove the route from the policy of " + from + ". " + to + " is not a member and stays as it is"
	}
	return "Remove " + from + " from the listen rule of " + to + ". " + from + " is not a member and stays as it is"
}

// disconnectMembers offers the routes between members, or only those of
// the member only, then says which policies change and asks again.
func (m *dashModel) disconnectMembers(only string) {
	items := m.disconnectCandidates(only)
	if len(items) == 0 {
		m.say("No route of a member to remove", false)
		return
	}
	project := term.Clean(m.projectDetail.Name)
	routes := make([][]string, len(items))
	for i := range items {
		routes[i] = strings.Fields(items[i].key)
		items[i].key = "" // the key column is for shortcuts
	}
	m.askMenu("Disconnect", items, 0, modeView, func(i int) *app.DashAction {
		r := routes[i]
		from, to, port := r[0], r[1], r[2]
		confirm := []menuItem{{label: "Cancel", note: "Change Nothing"},
			{label: "Disconnect", note: disconnectNote(m.projectDetail, from, to), danger: true}}
		m.askMenu("Disconnect "+from+" from "+to+" on port "+port+"?", confirm, 0, modeView, func(j int) *app.DashAction {
			if j != 1 {
				return nil
			}
			a := m.memberAction(opProjectDisconnect, "", "Disconnecting "+from+" from "+to,
				fmt.Sprintf("Disconnected %s from %s on port %s in %s", from, to, port, project))
			if a != nil {
				a.Argv = []string{from, to, port}
			}
			return a
		})
		return nil
	})
}

func (m *dashModel) memberChoices(r dashResult) {
	m.busy = ""
	if r.err != nil {
		m.say(term.Clean(r.err.Error()), true)
		return
	}
	m.status = ""
	if m.mode != modeView || m.viewSec != viewProjects || m.projectPath != r.act.Req.Name || m.projectDetail == nil {
		return
	}
	project := term.Clean(m.projectDetail.Name)
	if r.act.Req.Op == opProjectAcceptPlan {
		if len(r.projectIssues) == 0 {
			m.say("Nothing to change. The project matches the policies", false)
			return
		}
		changes, base := r.projectIssues, r.base
		items := []menuItem{{label: "Cancel", note: "Change Nothing"},
			{label: "Accept", note: "Save " + strconv.Itoa(len(changes)) + " " + term.Plural(len(changes), "change", "changes") + " to the project record only. VM permissions will stay the same"}}
		m.askMenuInfo("Update "+project+" to match the policies?", changes, items, 0, modeView, func(i int) *app.DashAction {
			if i != 1 {
				return nil
			}
			action := m.memberAction(opProjectAccept, "", "Updating "+project, "Updated "+project+" to match the policies")
			if action != nil {
				action.Argv = []string{base}
			}
			return action
		})
		return
	}
	members := map[string]bool{}
	for _, n := range m.members() {
		members[n] = true
	}
	var items []menuItem
	for _, v := range r.resp.VMs {
		if members[v.Name] || !policy.ValidName(v.Name) {
			continue
		}
		items = append(items, menuItem{label: v.Name, note: app.Shown(app.State(v))})
	}
	if len(items) == 0 {
		m.say("No other saved VMs to add", false)
		return
	}
	m.askMenu("Add a VM to "+project, items, 0, modeView, func(i int) *app.DashAction {
		name := items[i].label
		return m.memberAction(opProjectAdd, name, "Adding "+name, "Added "+name+" to "+project)
	})
}

// chooseCloneProject asks which project a clone joins, when there are
// projects to choose from.
func (m *dashModel) chooseCloneProject(a *app.DashAction) *app.DashAction {
	scan := m.start(&app.DashAction{Req: helperipc.Request{Op: opProjectChoices}, Local: true, Busy: "Listing projects"})
	if scan != nil {
		m.cloneAction, m.cloneBack = a, m.mode
	}
	return scan
}

func (m *dashModel) cloneChoices(r dashResult) *app.DashAction {
	a := m.cloneAction
	m.cloneAction = nil
	m.busy, m.status = "", ""
	if a == nil || m.mode != m.cloneBack {
		return nil
	}
	if len(r.projects) == 0 {
		return m.start(a) // no project to choose
	}
	items := []menuItem{{label: "No Project", note: "Keep the Copy Separate"}}
	for _, p := range r.projects {
		items = append(items, menuItem{label: term.Clean(p.Name), note: strconv.Itoa(len(p.Members)) + " " + term.Plural(len(p.Members), "member", "members")})
	}
	m.askMenu("Project for the Copy", items, 0, m.mode, func(i int) *app.DashAction {
		if i > 0 {
			a.Local, a.Project = true, r.projects[i-1].Path
			a.Done += " in " + term.Clean(r.projects[i-1].Name)
		}
		return m.start(a)
	})
	return nil
}
