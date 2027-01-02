package dashboard

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// Home: one optional project selection (Project: All, or one project) across
// Inventory, Attention and Activity; the report's own time and freshness; and
// the way back to where a jump from Home started.
//
// The selection only filters what the report already read. It is a view over
// data this user may already see: no read is added, no directory is crawled and
// no action takes its target from it. New VM, Clone, project edits and Host
// › Controls keep their own targets. It lasts for the session; nothing is
// saved.

// homeScope is the selected project: its path (the key) and name, or the
// zero value for All.
type homeScope struct{ path, name string }

// projectCheck is the last check of one project read this session.
type projectCheck struct {
	res app.ProjectResult
	at  time.Time
}

// scopeProject is the selected project as the index last read has it, or as
// it read when opened by its directory this session, and whether it is there.
// A project that is no longer listed stays selected and says so: other
// projects are never shown in its place.
func (m *dashModel) scopeProject() (app.ProjectResult, bool) {
	for _, list := range [][]app.ProjectResult{m.homeIndex, m.opened} {
		for _, p := range list {
			if p.Path == m.scope.path {
				return p, true
			}
		}
	}
	return app.ProjectResult{}, false
}

// scopeLabel is the selection as the section row shows it.
func (m *dashModel) scopeLabel() string {
	if m.scope.path == "" {
		return "Project: All"
	}
	return "Project: " + term.Clean(m.scope.name)
}

// isHomeSection: the section showing is one the selection applies to.
func (m *dashModel) isHomeSection() bool {
	g, _ := m.place()
	return g == screenHome && (m.mode == modeInventory || m.mode == modeMessages ||
		m.mode == modeView && (m.viewSec == viewAttention || m.viewSec == viewProjects && m.projectPath == ""))
}

// chooseScope opens the list of projects to select: All first, then each
// personal project, with its directory to tell two of the same name apart, then
// the projects opened by directory this session. Until the index is read the
// list says so and asks for it; it is shown again when it arrives.
func (m *dashModel) chooseScope() *app.DashAction {
	back := m.mode
	if back == modeMenu {
		back = m.menu.back // shown again over itself
	}
	items := []menuItem{{label: "All", note: "Every Resource This Account Can See"}}
	cur := 0
	choices := append(slices.Clone(m.homeIndex), m.opened...)
	for i, p := range choices {
		note := term.Clean(app.HomeShort(filepath.Dir(p.Path)))
		if i >= len(m.homeIndex) {
			note = "Opened by Directory · " + note
		}
		items = append(items, menuItem{label: term.Clean(p.Name), note: note})
		if p.Path == m.scope.path {
			cur = i + 1
		}
	}
	var read *app.DashAction
	switch {
	case !m.homeIndexRead:
		items[0].note = "Reading the projects…"
		m.scopeWait, read = true, reportAction()
	case len(choices) == 0 && len(m.homeIndexIssues) > 0:
		items[0].note = "The projects could not be read: " + term.Clean(strings.Join(m.homeIndexIssues, ". "))
	case len(choices) == 0:
		items[0].note = "No projects yet. New and Open Directory are on Projects"
	}
	m.askMenu("Show Project", items, cur, back, func(i int) *app.DashAction {
		m.scopeWait = false
		if i == 0 {
			m.setScope(homeScope{})
		} else if i-1 < len(choices) {
			m.setScope(homeScope{choices[i-1].Path, choices[i-1].Name})
			return m.scopeCheck()
		}
		return nil
	})
	return read
}

// scopeCheck reads the selected project's check, for Attention.
func (m *dashModel) scopeCheck() *app.DashAction {
	if m.scope.path == "" {
		return nil
	}
	return &app.DashAction{Req: helperipc.Request{Op: opProjects, Name: m.scope.path}, Local: true}
}

// projectChecked is the last check of the project at path read this session.
func (m *dashModel) projectChecked(path string) (projectCheck, bool) {
	if c, ok := m.checks[path]; ok {
		return c, true
	}
	for _, p := range m.projects {
		if p.Path == path {
			return projectCheck{p, m.readAt[opProjects]}, true
		}
	}
	return projectCheck{}, false
}

// setScope selects a project (or All) and keeps each Home selection in range.
func (m *dashModel) setScope(s homeScope) {
	m.scope = s
	m.repSel, m.viewSel[viewAttention] = 0, 0
}

// scopeGone is said when the selected project is no longer in the index.
func (m *dashModel) scopeGone() string {
	if m.scope.path == "" || !m.homeIndexRead {
		return ""
	}
	if _, ok := m.scopeProject(); ok {
		return ""
	}
	return "Project " + term.Clean(m.scope.name) + " is no longer listed. Press p to choose another or All"
}

// projectFilePaths are the full paths of a project's file members.
func projectFilePaths(p app.ProjectResult) map[string]bool {
	out := map[string]bool{}
	for _, mem := range p.Members {
		if mem.Kind == "file" && mem.File != "" {
			out[filepath.Join(filepath.Dir(p.Path), mem.File)] = true
		}
	}
	return out
}

// hostWide is the detail of a row the project cannot be joined to.
const hostWide = "Host-wide only. Choose All"

// homeRows are the Inventory rows: a Projects row, then the rows of `scuro
// report`, for All or for the selected project.
func (m *dashModel) homeRows() []app.ReportLine {
	if m.rep == nil {
		return nil
	}
	if m.scope.path == "" {
		return append([]app.ReportLine{m.projectsRow(m.homeIndex)}, app.ReportSummary(m.rep)...)
	}
	p, ok := m.scopeProject()
	if !ok {
		return nil
	}
	return append([]app.ReportLine{m.projectsRow([]app.ProjectResult{p})}, scopedSummary(m.rep, p)...)
}

// projectsRow is the dashboard's own first row: the projects and their members.
func (m *dashModel) projectsRow(ps []app.ProjectResult) app.ReportLine {
	var vms, files int
	for _, p := range ps {
		for _, mem := range p.Members {
			if mem.Kind == "file" {
				files++
			} else {
				vms++
			}
		}
	}
	l := app.ReportLine{Resource: "Projects", Count: len(ps), Scope: "Own", Complete: m.homeIndexRead,
		Detail: tallyParts(vms, "VM member", "VM members", files, "file", "files")}
	if !m.homeIndexRead {
		l.Detail = "Not read yet"
	}
	if len(m.homeIndexIssues) > 0 && m.scope.path == "" {
		l.Complete, l.Problem = false, strings.Join(m.homeIndexIssues, ". ")
		l.Detail = fmt.Sprintf("%d readable, %d not", len(ps), len(m.homeIndexIssues))
	}
	return l
}

// tallyParts joins the non-zero counts: "2 VM members, 1 file".
func tallyParts(parts ...any) string {
	var out []string
	for i := 0; i+2 < len(parts); i += 3 {
		n := parts[i].(int)
		if n > 0 {
			out = append(out, fmt.Sprintf("%d %s", n, term.Plural(n, parts[i+1].(string), parts[i+2].(string))))
		}
	}
	if len(out) == 0 {
		return "-"
	}
	return strings.Join(out, ", ")
}

// scopedSummary is the report summary of one project: the rows counted over
// the project's own resources only. A VM is a member only as a VM member,
// never because a file shares its name; images are those its member VMs use,
// vaults and disks those of its member VMs, routes and host access those
// that touch a member. Rows the project cannot be joined to (kernels,
// secrets, GPUs) say so and are never shown as zero.
func scopedSummary(r *app.ReportData, p app.ProjectResult) []app.ReportLine {
	member := p.IsVMMember
	sub := scopedReport(r, p)
	files := projectFilePaths(p)
	lines := app.ReportSummary(sub)
	listed := 0
	for _, mem := range p.Members {
		if mem.Kind == "vm" && vmExists(r.VMs, mem.Name) {
			listed++
		}
	}
	for i := range lines {
		l := &lines[i]
		l.Scope = "Project"
		switch l.Resource {
		case "Machines":
			if n := vmMembers(p) - listed; n > 0 && l.Complete {
				l.Detail += fmt.Sprintf(", %d not listed", n)
			}
		case "Routes":
			if !l.Complete {
				break
			}
			var open, agreed, remote, blocked, unavailable, outside int
			routes := scopedRoutes(r, p)
			for _, x := range routes {
				if !member(x.From) || !member(x.To) {
					outside++
				}
				switch x.Status {
				case app.StatusOpen:
					open++
				case app.StatusAgreed:
					agreed++
				case app.StatusRemote:
					remote++
				case app.StatusUnavailable:
					unavailable++
				default:
					blocked++
				}
			}
			l.Count = len(routes)
			lower := strings.ToLower
			l.Detail = tallyParts(open, lower(app.StatusOpen), lower(app.StatusOpen), agreed, lower(app.StatusAgreed), lower(app.StatusAgreed),
				remote, lower(app.StatusRemote), lower(app.StatusRemote), blocked, lower(app.StatusBlocked), lower(app.StatusBlocked),
				unavailable, lower(app.StatusUnavailable), lower(app.StatusUnavailable), outside, "outside", "outside")
		case "Host Access":
			if !l.Complete {
				break
			}
			hosts := scopedHostRows(r, p)
			open := len(keep(hosts, func(h app.HostRow) bool { return h.Open }))
			l.Count = len(hosts)
			l.Detail = tallyParts(open, "open", "open", len(hosts)-open, "closed", "closed")
		case "Policies":
			if l.Complete && len(sub.Policies) < len(files) {
				l.Detail += fmt.Sprintf(", %d outside the policy directories", len(files)-len(sub.Policies))
			}
		case "Guest Kernels", "Secrets", "GPUs":
			l.Complete, l.Detail, l.Problem, l.Scope = false, hostWide, hostWide, "Host"
		}
	}
	return lines
}

// scopedReport is the part of the report that belongs to project p (see
// scopedSummary). Net keeps only the members' own rules; routes are joined
// from the whole report, as both ends are needed.
func scopedReport(r *app.ReportData, p app.ProjectResult) *app.ReportData {
	member := p.IsVMMember
	sub := *r
	sub.VMs = keep(r.VMs, func(v helperipc.VMInfo) bool { return member(v.Name) })
	images := map[string]bool{}
	for _, v := range sub.VMs {
		images[v.Image] = true
	}
	sub.Images = keep(r.Images, func(im helperipc.ImageInfo) bool { return images[im.Name] })
	sub.Vaults = keep(r.Vaults, func(v helperipc.VaultInfo) bool { return member(v.Name) })
	sub.Disks = keep(r.Disks, func(d helperipc.DiskInfo) bool { return member(d.Name) })
	sub.Forwards = keep(r.Forwards, func(f app.ForwardRow) bool { return member(f.Name) })
	files := projectFilePaths(p)
	sub.Policies = keep(r.Policies, func(f app.PolFile) bool { return files[f.Path] })
	sub.Net = keep(r.Net, func(n helperipc.VMNet) bool { return member(n.Name) })
	sub.Unread = map[string]string{}
	for k, v := range r.Unread {
		sub.Unread[k] = v
	}
	return &sub
}

// homeData is the report as Home shows it: whole, or the selected project's
// part. nil before the first read or while the project is not listed.
func (m *dashModel) homeData() *app.ReportData {
	if m.rep == nil || m.scope.path == "" {
		return m.rep
	}
	p, ok := m.scopeProject()
	if !ok {
		return nil
	}
	return scopedReport(m.rep, p)
}

// homeRoutes are the routes Home counts: all, or those touching a member.
func (m *dashModel) homeRoutes() []app.RouteRow {
	if m.rep == nil {
		return nil
	}
	if m.scope.path == "" {
		return app.BuildRoutes(m.rep.Net)
	}
	p, _ := m.scopeProject()
	return scopedRoutes(m.rep, p)
}

// scopedRoutes are the routes with a member of p at one end or both. Routes
// are joined from the whole report, as both ends are needed.
func scopedRoutes(r *app.ReportData, p app.ProjectResult) []app.RouteRow {
	return keep(app.BuildRoutes(r.Net), func(x app.RouteRow) bool { return p.IsVMMember(x.From) || p.IsVMMember(x.To) })
}

// scopedHostRows are the host access rows of p's members.
func scopedHostRows(r *app.ReportData, p app.ProjectResult) []app.HostRow {
	sub := keep(r.Net, func(n helperipc.VMNet) bool { return p.IsVMMember(n.Name) })
	return keep(app.BuildHostRows(sub, r.Firewall), func(h app.HostRow) bool { return p.IsVMMember(h.VM) })
}

func vmMembers(p app.ProjectResult) int {
	n := 0
	for _, mem := range p.Members {
		if mem.Kind == "vm" {
			n++
		}
	}
	return n
}

func keep[T any](in []T, ok func(T) bool) []T {
	var out []T
	for _, x := range in {
		if ok(x) {
			out = append(out, x)
		}
	}
	return out
}

// inScope says whether an Attention item belongs in the selected project.
// Host-wide items (kernels, GPUs, builds, a part of the report that could
// not be read) stay in every selection: they can affect any project, and a
// selection never hides a coverage problem.
func (m *dashModel) inScope(a app.AttnItem) bool {
	if m.scope.path == "" {
		return true
	}
	p, ok := m.scopeProject()
	if !ok {
		return a.Kind == "Inventory"
	}
	return itemInProject(p, a, m.rep)
}

// itemInProject: item a is about a resource of project p, or about the
// whole host.
func itemInProject(p app.ProjectResult, a app.AttnItem, r *app.ReportData) bool {
	switch a.Kind {
	case "Machine", "Vault", "Disk":
		return p.IsVMMember(a.Key)
	case "Image":
		for _, v := range r.VMs {
			if v.Image == a.Key && p.IsVMMember(v.Name) {
				return true
			}
		}
		return false
	case "Policy":
		return projectFilePaths(p)[a.Key]
	case "Route":
		from, to := routeEnds(a.Key)
		return p.IsVMMember(from) || p.IsVMMember(to)
	case "Build":
		if a.Screen == screenMachines && a.Key != "" {
			return p.IsVMMember(a.Key)
		}
	}
	return true
}

// reportAt is the time of the report in view, for the header and section row.
func (m *dashModel) reportAt() time.Time {
	if m.rep != nil && !m.rep.At.IsZero() {
		return m.rep.At
	}
	return m.readAt[opReport]
}

// freshnessLine says, on Inventory and Attention, that the last refresh of
// the report failed while an older one is shown. It is drawn at once, above
// the rows, and no filter or selection hides it.
func (m *dashModel) freshnessLine(w int) []string {
	switch {
	case m.repErr == "" || m.rep == nil:
		return nil
	}
	text := "Refresh failed. Showing " + m.set.clock(m.reportAt()) + ". Press r to retry. " + m.repErr
	var out []string
	for _, l := range wrapText(text, max(w-2, 10))[:1] {
		out = append(out, m.fit([]seg{{" " + l, term.AnsiYellow}}, w, false, ""))
	}
	return out
}

// The way back. A jump from Home (Enter on Inventory, Attention or the
// Projects row) remembers where it started, and Esc on the section it led to
// goes back there, before it clears anything on that section. A deliberate
// change of screen or section forgets the way back. The Machines filter the
// jump cleared is put back either way.

type homeOrigin struct {
	screen, sec int
	repSel      int
	attnSel     int
	filter      string // the Machines filter before the jump
	from        string // the section's name, for the cue
	// Where every screen stood before the jump, so the one it led to is as
	// it was: its section, the Machines view and the selected VM.
	lastSec [numScreens]int
	machSec bool
	listSec int
	vm      string
	// Details page state when jumping from Machine Details (e.g. Reach → Activity).
	inInfo   bool
	infoVM   string
	infoDef  string
	infoInst string
	infoSec  int
	infoTop  int
	// Previous Network Activity filters, restored on Back.
	actVM      string
	actDest    string
	actStopped bool
	actSel     int
}

const maxBack = 4

// pushBack remembers the screen or detail page showing before a jump.
func (m *dashModel) pushBack() {
	g, i := m.place()
	from := screenSections[g][i].name
	var infoDef, infoInst string
	if m.mode == modeInfo {
		from = term.Clean(m.infoVM) + " › " + detailNames[m.infoSec]
		if v, ok := app.VMOfName(m.allVMs, m.infoVM); ok {
			infoDef, infoInst = v.Definition, v.Instance
		}
	}
	o := homeOrigin{screen: g, sec: i, repSel: m.repSel, attnSel: m.viewSel[viewAttention], filter: m.filter, from: from,
		lastSec: m.lastSec, machSec: m.machSec, listSec: m.listSec,
		inInfo: m.mode == modeInfo, infoVM: m.infoVM, infoDef: infoDef, infoInst: infoInst, infoSec: m.infoSec, infoTop: m.infoTop,
		actVM: m.actVM, actDest: m.actDest, actStopped: m.actStopped, actSel: m.viewSel[viewNetActivity]}
	if v, ok := m.selected(); ok {
		o.vm = v.Name
	}
	if n := len(m.backStack); n > 0 && m.backStack[n-1] == o {
		return
	}
	m.backStack = append(m.backStack, o)
	if len(m.backStack) > maxBack {
		m.backStack = m.backStack[len(m.backStack)-maxBack:]
	}
}

// goBack returns to the section or detail page the last jump started from.
func (m *dashModel) goBack() *app.DashAction {
	n := len(m.backStack)
	o := m.backStack[n-1]
	m.backStack = m.backStack[:n-1]
	m.lastSec, m.machSec, m.listSec = o.lastSec, o.machSec, o.listSec
	m.actVM, m.actDest, m.actStopped, m.viewSel[viewNetActivity] = o.actVM, o.actDest, o.actStopped, o.actSel
	m.restoreFilter(o)
	if m.loaded {
		m.setVMs(m.allVMs) // the view and filter as they were
	}
	if i := slices.IndexFunc(m.vms, func(v helperipc.VMInfo) bool { return v.Name == o.vm }); i >= 0 {
		m.sel = i
	}
	a := m.gotoSection(o.screen, o.sec)
	m.repSel, m.viewSel[viewAttention] = o.repSel, o.attnSel
	if o.inInfo {
		i := slices.IndexFunc(m.vms, func(v helperipc.VMInfo) bool { return v.Name == o.infoVM })
		if i < 0 {
			m.info = nil
			m.say(term.Clean(o.infoVM)+" is no longer in the list", false)
			return a
		}
		v := m.vms[i]
		m.sel = i
		if v.Definition != o.infoDef {
			m.info = nil
			m.say(term.Clean(o.infoVM)+" was replaced", false)
			return a
		}
		if v.Instance != o.infoInst {
			m.info = nil
			m.say(term.Clean(o.infoVM)+" restarted or changed state", false)
			return a
		}
		m.infoVM, m.infoSec, m.infoTop = o.infoVM, o.infoSec, o.infoTop
		m.mode = modeInfo
		return m.openInfo()
	}
	return a
}

// dropBack forgets the way back after a deliberate move, and puts back the
// Machines filter the first jump cleared.
func (m *dashModel) dropBack() {
	if len(m.backStack) == 0 {
		return
	}
	m.restoreFilter(m.backStack[0])
	m.backStack = nil
}

func (m *dashModel) restoreFilter(o homeOrigin) {
	if m.filter != o.filter {
		m.filter = o.filter
		if m.loaded {
			m.setVMs(m.allVMs)
		}
	}
}

// atSectionRoot: a section shows, not a page opened from it.
func (m *dashModel) atSectionRoot() bool {
	return isScreenMode(m.mode) && !(m.mode == modeView && m.viewSec == viewProjects && m.projectPath != "") &&
		!(m.mode == modeMessages && m.actDetail != 0)
}

// backCue is the note at the right of the section row while a way back is
// kept: where Esc goes.
func (m *dashModel) backCue() []seg {
	if len(m.backStack) == 0 || !m.atSectionRoot() {
		return nil
	}
	return []seg{{"From " + m.backStack[len(m.backStack)-1].from + " · Esc Back", term.AnsiBrightCyan}, {" · ", term.AnsiDim}}
}
