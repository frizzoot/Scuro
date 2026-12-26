package dashboard

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// Network › Routes is the one place for a route: its details (Enter), the
// removal of one rule (x) and a new connection (n). The table shows the
// permissions in the policies, not a test of a connection. Every change is
// read and checked first, shown with Back selected, and written only as it
// was shown: the worker reads the policies again and refuses when anything
// differs.

// Local operations of the route changes.
const (
	opRoutePlan  = "dashboard-route-plan"  // read and check a route change
	opRouteApply = "dashboard-route-apply" // write a reviewed route change
)

// What Routes shows (f).
const (
	routeAll = iota
	routeReview
	routeWaiting
	routeRemote
	routeHost
	numRouteShows
)

var routeShowNames = [numRouteShows]string{"All", "Needs Review", "Waiting", "Remote", "Host Forwards"}

// allRoutes are the routes of every VM shown, whatever the filter.
func (m *dashModel) allRoutes() []app.RouteRow { return app.BuildRoutes(m.net) }

// routeRows are the routes the Routes section shows: those of the filter,
// and of one VM when the list was opened for it.
func (m *dashModel) routeRows() []app.RouteRow {
	var out []app.RouteRow
	for _, r := range m.allRoutes() {
		if m.routeVM != "" && r.From != m.routeVM && r.To != m.routeVM {
			continue
		}
		keep := true
		switch m.routeShow {
		case routeReview:
			keep = r.Status == app.StatusBlocked || r.Status == app.StatusUnavailable
		case routeWaiting:
			keep = r.Status == app.StatusAgreed
		case routeRemote:
			keep = r.Status == app.StatusRemote
		case routeHost:
			keep = r.From == policy.PeerHost
		}
		if keep {
			out = append(out, r)
		}
	}
	return out
}

// routeFilterNote says what the list holds when it is not every route.
func (m *dashModel) routeFilterNote() string {
	var parts []string
	if m.routeShow != routeAll {
		parts = append(parts, routeShowNames[m.routeShow])
	}
	if m.routeVM != "" {
		parts = append(parts, "VM "+term.Clean(m.routeVM))
	}
	return strings.Join(parts, " · ")
}

// routeNeedsReview counts the routes that are Blocked or Unavailable.
func routeNeedsReview(rows []app.RouteRow) int {
	n := 0
	for _, r := range rows {
		if r.Status == app.StatusBlocked || r.Status == app.StatusUnavailable {
			n++
		}
	}
	return n
}

// routeExplain says what the policies give for a route, and what can be
// done about it here. It never says more about an unavailable end than the
// rule in the other end's policy.
func routeExplain(r app.RouteRow) string {
	switch {
	case r.Status == app.StatusUnavailable && r.Unavailable == "to":
		return fmt.Sprintf("%s still has a rule for %s:%d. This account cannot check %s: it may have been removed, another account may manage it, or its policy cannot be read. The rule on %s can be removed.",
			r.From, r.To, r.Port, r.To, r.From)
	case r.Status == app.StatusUnavailable:
		return fmt.Sprintf("%s lets %s connect on port %d. This account cannot check %s. %s can be removed from this rule. The other callers of the port stay.",
			r.To, r.From, r.Port, r.From, r.From)
	case r.Status == app.StatusBlocked && r.Fix != "":
		return r.Note + ". The smallest change: in the policy of " + r.FixVM + ", " + term.LowerFirst(r.Fix) + ". Compare the permissions on both ends before giving access."
	case r.Status == app.StatusBlocked:
		return r.Note + ". Compare the permissions on both ends."
	case r.Status == app.StatusRemote:
		return r.Note + ". Only the rule on this host can be removed here."
	case r.From == policy.PeerHost && r.Status == app.StatusAgreed:
		return fmt.Sprintf("The policy of %s lets this host connect on port %d. %s. Removing the permission is not the same as closing a forward.", r.To, r.Port, r.Note)
	case r.From == policy.PeerHost:
		return fmt.Sprintf("The policy of %s lets this host connect on port %d, for example with a forward. Removing the permission is not the same as closing a forward.", r.To, r.Port)
	case r.Status == app.StatusAgreed:
		return "Both policies allow it. " + r.Note + ". The service itself is not tested."
	}
	return "Both policies allow it and both VMs run. The service itself is not tested."
}

// selectedRoute is the route selected in the Routes list. Every row comes
// from a rule in a policy of this account, so every row has a rule that x
// can take away.
func (m *dashModel) selectedRoute() (app.RouteRow, bool) {
	rows := m.routeRows()
	i := m.netSel[secRoutes]
	if i < 0 || i >= len(rows) {
		return app.RouteRow{}, false
	}
	return rows[i], true
}

// routeCurrent says whether the route data is current: read, and the last
// read did not fail.
func (m *dashModel) routeCurrent() bool {
	if m.netErr != "" || !m.netLoaded {
		why := "The network rules are not read yet"
		if m.netErr != "" {
			why = "The network rules cannot be read now: " + m.netErr
		}
		m.say(why+". Nothing was changed", true)
		return false
	}
	return true
}

// routeDetail is Enter on a route: what both ends say, and what can be done.
func (m *dashModel) routeDetail() *app.DashAction {
	r, ok := m.selectedRoute()
	if !ok {
		return nil
	}
	key := routeKey(r)
	info := []string{
		fmt.Sprintf("Route: %s → %s · TCP %d", r.From, r.To, r.Port),
		"Status: " + r.Status,
		"",
		routeExplain(r),
	}
	for _, end := range []string{r.From, r.To} {
		if v, ok := app.VMOfName(m.allVMs, end); ok {
			info = append(info, app.LabelAndHost(v.Label, v.Name)+": "+app.Shown(app.State(v)))
		}
	}
	items := []menuItem{{label: "Back", note: "Return to Routes"}}
	if !m.readOnly {
		items = append(items, menuItem{label: "Remove Rule", note: "Review What Changes First"})
	}
	var opens []string
	for _, end := range []string{r.From, r.To} {
		if _, ok := app.VMOfName(m.allVMs, end); ok && !slices.Contains(opens, end) {
			opens = append(opens, end)
			items = append(items, menuItem{label: "Open " + end, note: "Show the VM in Machines"})
		}
	}
	m.askMenuInfo("Route Details", info, items, 0, modeNet, func(i int) *app.DashAction {
		cur, ok := m.selectedRoute()
		if !ok || routeKey(cur) != key {
			m.say("The route changed while its details were open. Choose it again", true)
			return nil
		}
		switch it := items[i].label; {
		case it == "Remove Rule":
			return m.routeRemove()
		case strings.HasPrefix(it, "Open "):
			return m.showInMachines(strings.TrimPrefix(it, "Open "), modeNet)
		}
		return nil
	})
	return nil
}

// routeEditArgv is a route change as an action carries it.
func routeEditArgv(e app.RouteEdit) []string {
	mode := "remove"
	if e.Connect {
		mode = "connect"
	}
	return []string{e.From, e.To, strconv.Itoa(e.Port), mode}
}

func routeEditOf(argv []string) (app.RouteEdit, bool) {
	if len(argv) < 4 {
		return app.RouteEdit{}, false
	}
	port, err := strconv.Atoi(argv[2])
	if err != nil {
		return app.RouteEdit{}, false
	}
	return app.RouteEdit{From: argv[0], To: argv[1], Port: port, Connect: argv[3] == "connect"}, true
}

// routeRemove is x: read and check the removal of the selected route's
// rules, then review it.
func (m *dashModel) routeRemove() *app.DashAction {
	r, ok := m.selectedRoute()
	if !ok {
		m.say("Select a route to review its removal", true)
		return nil
	}
	if !m.mayChange() || !m.routeCurrent() {
		return nil
	}
	m.mode = modeNet
	return m.start(&app.DashAction{Req: helperipc.Request{Op: opRoutePlan}, Local: true,
		Argv: routeEditArgv(app.RouteEdit{From: r.From, To: r.To, Port: r.Port}), Busy: "Reading the rules"})
}

// routeConnect is n on Routes: choose the caller, the VM it may reach and
// the port. The review follows; nothing is written before it.
func (m *dashModel) routeConnect() *app.DashAction {
	if !m.mayChange() || !m.routeCurrent() {
		return nil
	}
	var names []string
	for _, v := range m.net {
		names = append(names, v.Name)
	}
	if len(names) < 2 {
		m.say("A connection needs two VMs that this account manages", true)
		return nil
	}
	if r, ok := m.selectedRoute(); ok && slices.Contains(names, r.From) {
		// The VM of the selected route comes first.
		names = append([]string{r.From}, slices.DeleteFunc(slices.Clone(names), func(n string) bool { return n == r.From })...)
	}
	label := func(n string) menuItem {
		it := menuItem{label: n}
		if v, ok := app.VMOfName(m.allVMs, n); ok {
			it.label, it.note = app.LabelAndHost(v.Label, n), app.Shown(app.State(v))
		}
		return it
	}
	var from []menuItem
	for _, n := range names {
		from = append(from, label(n))
	}
	m.askMenu("Connect From Which VM?", from, 0, modeNet, func(i int) *app.DashAction {
		src := names[i]
		var dst []string
		var to []menuItem
		for _, n := range names {
			if n != src {
				dst = append(dst, n)
				to = append(to, label(n))
			}
		}
		m.askMenu("Let "+src+" Reach Which VM?", to, 0, modeNet, func(j int) *app.DashAction {
			target := dst[j]
			m.askText("Port on "+target+":", modeNet, func(text string) *app.DashAction {
				port, err := strconv.Atoi(text)
				if err != nil || port < 1 || port > 65535 {
					m.say("Enter a port from 1 to 65535", true)
					return nil
				}
				return m.start(&app.DashAction{Req: helperipc.Request{Op: opRoutePlan}, Local: true,
					Argv: routeEditArgv(app.RouteEdit{From: src, To: target, Port: port, Connect: true}), Busy: "Reading the rules"})
			})
			return nil
		})
		return nil
	})
	return nil
}

// routePlanned shows a read route change: every VM it changes and how,
// the end that stays as it is, the projects, the rules that stay, Back
// first. A change a running VM cannot take is named before anything is
// written.
func (m *dashModel) routePlanned(r dashResult) {
	m.finishing = nil // a plan only reads: the change, if any, is the action
	m.busy, m.status = "", ""
	plan := r.route
	if plan == nil || r.err != nil {
		m.say("Cannot read the rules. Nothing was changed", true)
		return
	}
	e := plan.Edit
	if plan.Problem != "" {
		m.say(term.Clean(plan.Problem)+". Nothing was changed", true)
		return
	}
	if plan.Nothing {
		if e.Connect {
			m.say(fmt.Sprintf("The policies already let %s reach %s on port %d", e.From, e.To, e.Port), false)
		} else {
			m.say("No rule of this route is in a policy that this account manages", false)
		}
		return
	}
	title := "Remove Rule?"
	if e.Connect {
		title = "Connect?"
	}
	// The policies already say what was asked, but a project record does
	// not, such as after an update that failed: only the records change.
	recordsOnly := len(plan.Sides) == 0
	if recordsOnly {
		title = "Update Projects?"
	}
	info := []string{"Route: " + e.String(), ""}
	for _, s := range plan.Sides {
		info = append(info, m.vmShown(s.VM)+": "+s.What)
		for _, c := range s.Changes {
			info = append(info, "  "+c)
		}
		for _, d := range s.Dropped {
			info = append(info, "  Also removes "+d)
		}
		if s.Blocker != "" {
			info = append(info, "  Stop required: "+s.Blocker)
		}
	}
	for _, u := range plan.Unavailable {
		info = append(info, u+": Unavailable. No change to this VM")
	}
	var update []string
	for _, p := range plan.Projects {
		switch {
		case !e.Connect && p.Listed:
			info = append(info, "Project "+term.Clean(p.Name)+": Remove the matching project entry")
			update = append(update, p.Path)
		case e.Connect && !p.Listed:
			info = append(info, "Project "+term.Clean(p.Name)+": Both are members. The route can be listed there")
		}
	}
	if len(plan.Projects) == 0 {
		info = append(info, "Projects: No changes")
	}
	for _, issue := range plan.ProjectIssues {
		info = append(info, "Warning: a project cannot be read: "+term.Clean(issue))
	}
	if len(plan.Stays) > 0 {
		info = append(info, "Other rules: "+strings.Join(plan.Stays, "; "))
	}
	if recordsOnly {
		info = append(info, "VM policies: No changes. Only the project record needs updating")
	}
	info = append(info, "Policy files: No changes")
	items := []menuItem{{label: "Back", note: "Change Nothing"}}
	if plan.Blocked() {
		info = append(info, "", "Save your work in the VM. Stop it first, then review the change again. No changes were saved.")
		for _, s := range plan.Sides {
			if s.Blocker != "" {
				items = append(items, menuItem{label: "Open " + s.VM, note: "Show the VM in Machines"})
			}
		}
		m.askMenuInfo(title, info, items, 0, modeNet, func(i int) *app.DashAction {
			if i == 0 {
				return nil
			}
			return m.showInMachines(strings.TrimPrefix(items[i].label, "Open "), modeNet)
		})
		return
	}
	type choice struct{ update []string }
	var choices []choice
	switch {
	case recordsOnly && e.Connect:
		for _, p := range plan.ProjectsPending() {
			items = append(items, menuItem{label: "List in " + term.Clean(p.Name), note: "Record the Route in the Project"})
			choices = append(choices, choice{[]string{p.Path}})
		}
	case recordsOnly:
		items = append(items, menuItem{label: "Update Projects", note: "Remove the Matching Project Entries"})
		choices = append(choices, choice{update})
	case e.Connect:
		items = append(items, menuItem{label: "Connect", note: "Change the VM Rules Only"})
		choices = append(choices, choice{nil})
		for _, p := range plan.Projects {
			if !p.Listed {
				items = append(items, menuItem{label: "Connect and List in " + term.Clean(p.Name), note: "Also Record the Route in the Project"})
				choices = append(choices, choice{[]string{p.Path}})
			}
		}
	case len(update) > 0:
		items = append(items, menuItem{label: "Remove Rule", note: "And the Matching Project Entries", danger: true},
			menuItem{label: "Remove Rule Only", note: "The Projects Keep Their Entry", danger: true})
		choices = append(choices, choice{update}, choice{nil})
	default:
		items = append(items, menuItem{label: "Remove Rule", note: "Exactly the Changes Shown", danger: true})
		choices = append(choices, choice{nil})
	}
	key, digest := routeKey(app.RouteRow{From: e.From, To: e.To, Port: e.Port}), plan.Digest()
	m.askMenuInfo(title, info, items, 0, modeNet, func(i int) *app.DashAction {
		if i == 0 {
			return nil
		}
		if !recordsOnly && !e.Connect && !slices.ContainsFunc(m.allRoutes(), func(x app.RouteRow) bool { return routeKey(x) == key }) {
			m.say("The route is no longer in the list. Nothing was changed", true)
			return nil
		}
		target := e.From
		if len(plan.Sides) > 0 {
			target = plan.Sides[0].VM
		}
		verb, done := "Removing the rule", "Removed the rule "+e.String()
		switch {
		case recordsOnly:
			verb, done = "Updating the projects", "Updated the projects for "+e.String()
		case e.Connect:
			verb, done = "Connecting", "Connected "+e.String()
		}
		// The projects to check again after the change: those that list
		// either VM, and those the change records the route in.
		recheck := slices.Clone(choices[i-1].update)
		for _, side := range plan.Sides {
			for _, p := range m.projectsOfVM(side.VM) {
				if !slices.Contains(recheck, p) {
					recheck = append(recheck, p)
				}
			}
		}
		argv := append(append(append(append(routeEditArgv(e), digest), choices[i-1].update...), ""), recheck...)
		return m.start(&app.DashAction{Req: helperipc.Request{Op: opRouteApply, Name: target}, Local: true, Argv: argv, Busy: verb, Done: done})
	})
}

// vmShown is a VM as label and hostname, when the dashboard knows its label.
func (m *dashModel) vmShown(name string) string {
	if v, ok := app.VMOfName(m.allVMs, name); ok {
		return app.LabelAndHost(v.Label, name)
	}
	return name
}

// runRouteApply writes a reviewed route change, after reading it again: a
// change that is not exactly the one reviewed writes nothing.
func runRouteApply(be app.Backend, a app.DashAction) dashResult {
	r := dashResult{act: a, resp: &helperipc.Response{}}
	e, ok := routeEditOf(a.Argv)
	if !ok || len(a.Argv) < 5 {
		r.err = app.ErrRouteChanged
		return r
	}
	plan := app.PlanRoute(be, e)
	if plan.Problem != "" || plan.Blocked() || plan.Digest() != a.Argv[4] {
		r.err = app.ErrRouteChanged
		return r
	}
	update, recheck := routeApplyLists(a.Argv)
	for _, s := range app.ApplyRoutePlan(be, plan, update) {
		r.steps = append(r.steps, recStep{name: s.What, result: s.Result, why: s.Why})
	}
	forgetProjectIndex()
	r.projects = recheckProjects(be, recheck)
	return r
}

// routeApplyLists are the project files a route change records the route
// in, and the projects to check again after it, as runRouteApply's argv
// carries them after the route and the plan's digest.
func routeApplyLists(argv []string) (update, recheck []string) {
	if len(argv) <= 5 {
		return nil, nil
	}
	update = argv[5:]
	if i := slices.Index(update, ""); i >= 0 {
		update, recheck = update[:i], update[i+1:]
	}
	return update, recheck
}

// recheckProjects checks the projects at paths again, after a change to
// the rules of their VMs. A check that fails says so in its result.
func recheckProjects(be app.Backend, paths []string) []app.ProjectResult {
	var out []app.ProjectResult
	for _, p := range paths {
		out = append(out, app.ReadProject(p, be))
	}
	return out
}

// takeChecks keeps the projects checked again after a change, as a check
// of each project read by its path.
func (m *dashModel) takeChecks(paths []string, projects []app.ProjectResult) {
	for i, p := range projects {
		if i < len(paths) {
			m.setProjects(dashResult{act: app.DashAction{Req: helperipc.Request{Op: opProjects, Name: paths[i]}}, projects: []app.ProjectResult{p}})
		}
	}
}

// routeApplied says how a route change ended: each step that did not
// complete is named, and nothing is retried or undone by itself.
func (m *dashModel) routeApplied(r dashResult) *app.DashAction {
	m.busy = ""
	if r.err != nil {
		m.say(term.Sentence(term.Clean(r.err.Error())), true)
		return &app.DashAction{Req: helperipc.Request{Op: helperipc.OpNetwork}}
	}
	var bad []string
	warn, unsaved, record := false, false, false
	for _, s := range r.steps {
		if s.result != resCompleted {
			warn = true
			unsaved = unsaved || s.result == "Partial"
			record = record || s.result == "Failed" && strings.HasPrefix(s.name, "Update project ")
			bad = append(bad, s.name+": "+s.result+strings.TrimSuffix(" ("+s.why+")", " ()"))
		}
	}
	switch {
	case record:
		// The policies changed; only a record did not. A removed route is
		// no longer listed, so the retry does not need its row: it reads
		// this route's plan again, which then changes only the project
		// entries, and shows it for review before it writes anything.
		// Say what changed from the steps that completed: a retry that
		// only writes the project changes no VM rule.
		rulesChanged := slices.ContainsFunc(r.steps, func(s recStep) bool {
			return s.result == resCompleted && !strings.HasPrefix(s.name, "Update project ")
		})
		lead := "Partial: The VM rules changed. A project record was not updated. "
		if !rulesChanged {
			lead = "Scuro could not update the project record. This attempt left the VM rules unchanged. "
		}
		m.sayResult(lead+strings.Join(bad, ". "), true)
		if e, ok := routeEditOf(r.act.Argv); ok {
			info := append([]string{"Route: " + e.String(), ""}, bad...)
			info = append(info, "", "Retry reads the rules and the projects again, then shows the update for review.",
				"Otherwise, open the project in Home › Projects and press A. That reviews all differences.")
			items := []menuItem{{label: "Back", note: "Change Nothing"}, {label: "Retry Project Update", note: "Review This Route's Project Entries Again"}}
			m.askMenuInfo("Project Update Failed", info, items, 0, modeNet, func(i int) *app.DashAction {
				if i == 0 || !m.mayChange() {
					return nil
				}
				return m.start(&app.DashAction{Req: helperipc.Request{Op: opRoutePlan}, Local: true, Argv: routeEditArgv(e), Busy: "Reading the rules"})
			})
		}
	case unsaved:
		// A removed route is no longer listed, so its review cannot be
		// opened again from the list. The VM's own policy screen can save
		// the rules in force: Save Policy As, then Apply Policy File.
		m.sayResult("Partial: The rules are active but unsaved. Restarting restores the old rules. In Access › VM Rules, select the VM. Press s to export, then P to review the entire policy. "+strings.Join(bad, ". "), true)
	case warn:
		m.sayResult("Partial: "+strings.Join(bad, ". ")+". Review the route again to finish", true)
	default:
		m.sayResult(r.act.Done, false)
	}
	if i := slices.Index(r.act.Argv, ""); i >= 5 {
		m.takeChecks(r.act.Argv[i+1:], r.projects)
	}
	return &app.DashAction{Req: helperipc.Request{Op: helperipc.OpNetwork}}
}

// routeFilter is f on Routes: the next view of the list.
func (m *dashModel) routeFilter() {
	items := make([]menuItem, 0, numRouteShows+1)
	for i, n := range routeShowNames {
		note := ""
		if i == m.routeShow {
			note = "Shown Now"
		}
		items = append(items, menuItem{label: n, note: note})
	}
	if m.routeVM != "" {
		items = append(items, menuItem{label: "Every VM", note: "Show the Routes of Every VM, Not Only " + m.routeVM})
	}
	m.askMenu("Show Which Routes?", items, m.routeShow, modeNet, func(i int) *app.DashAction {
		if i >= numRouteShows {
			m.routeVM = ""
		} else {
			m.routeShow = i
		}
		m.netSel[secRoutes] = 0
		return nil
	})
}

// showRoutesOf opens Network › Routes with the routes of one VM.
func (m *dashModel) showRoutesOf(name string, from dashMode) *app.DashAction {
	m.mode = from
	m.pushBack()
	m.routeShow, m.routeVM = routeAll, name
	m.netSel[secRoutes] = 0
	return m.gotoSection(screenNetwork, sectionIndex(screenNetwork, "Routes"))
}
