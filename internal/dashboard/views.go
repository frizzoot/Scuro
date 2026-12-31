package dashboard

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"scuro/internal/app"
	"scuro/internal/doctor"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// Views gather one question across every kind of thing, where the other
// sections list one kind each: what needs attention (Home), what the VMs did
// with the network (Access), how far each VM's protections are proven (Host › Trust),
// and the checks of scuro doctor (Host › Doctor). They only read.

const (
	viewAttention = iota
	viewNetActivity
	viewTrust
	viewDoctor
	viewProjects
	viewVMRules
	numViews
)

// Local read operations of the views.
const (
	opDetails = "dashboard-details" // the details and network activity of every running VM
	opDoctor  = "dashboard-doctor"  // the checks of scuro doctor
)

// viewAction asks for the data of view v.
func (m *dashModel) viewAction(v int) *app.DashAction {
	switch v {
	case viewProjects:
		return &app.DashAction{Req: helperipc.Request{Op: opProjects, Name: m.projectPath}, Local: true}
	case viewAttention:
		return reportAction()
	case viewNetActivity:
		return &app.DashAction{Req: helperipc.Request{Op: opDetails, All: m.wantAll()}, Local: true}
	case viewTrust:
		return &app.DashAction{Req: helperipc.Request{Op: helperipc.OpList, All: m.wantAll()}}
	case viewDoctor:
		return &app.DashAction{Req: helperipc.Request{Op: opDoctor}, Local: true}
	case viewVMRules:
		return &app.DashAction{Req: helperipc.Request{Op: opPolicyScan}, Local: true}
	}
	return nil
}

// viewSource is the read that fills view v (see sectionSource).
func viewSource(v int) string {
	switch v {
	case viewProjects:
		return opProjects
	case viewAttention:
		return opReport
	case viewNetActivity:
		return opDetails
	case viewTrust:
		return helperipc.OpList
	case viewVMRules:
		return opPolicyScan
	}
	return opDoctor
}

// vmDetails is what opDetails reads of the running and paused VMs, by name.
type vmDetails struct {
	info map[string]*helperipc.VMDetail
	net  map[string]*helperipc.NetActivity
	// missing counts the VMs that could not be read, so that a partial read
	// cannot look like a clean result.
	missing int
	// old: the daemon does not know network activity. It has only the recent
	// refusals in info.
	old bool
}

func readDetails(be app.Backend, all bool) (vmDetails, error) {
	resp, err := be(helperipc.Request{Op: helperipc.OpList, All: all})
	if err == nil && resp.Error != "" {
		err = errors.New(resp.Error)
	}
	if err != nil {
		return vmDetails{}, err
	}
	out := vmDetails{info: map[string]*helperipc.VMDetail{}, net: map[string]*helperipc.NetActivity{}}
	for _, v := range resp.VMs {
		if app.State(v) == helperipc.StateStopped {
			continue
		}
		r, err := be(helperipc.Request{Op: helperipc.OpInfo, Name: v.Name})
		if err != nil || r.Error != "" || r.Info == nil {
			out.missing++
			continue
		}
		out.info[v.Name] = r.Info
		if out.old {
			continue
		}
		req := helperipc.Request{Op: helperipc.OpNetActivity, Name: v.Name}
		switch r, err := be(req); {
		case err == nil && r.Error == "" && r.NetActivity != nil:
			out.net[v.Name] = r.NetActivity
		case err == nil && helperipc.IsOldDaemon(req.Op, r.Error):
			out.old = true
		default:
			out.missing++
		}
	}
	return out, nil
}

// readDoctor runs the checks of scuro doctor for the Doctor section. Hints
// are left out: they are commands, and the dashboard shows none.
func readDoctor() []app.DoctorFinding {
	_, res := app.DoctorResults(true)
	return doctorFindings(res)
}

// doctorFindings are the rows of the Doctor section for the results of the
// checks.
func doctorFindings(res []doctor.Result) []app.DoctorFinding {
	var out []app.DoctorFinding
	for _, r := range res {
		level := "Error"
		switch r.Level {
		case doctor.OK:
			level = "OK"
		case doctor.Warn:
			level = "Warning"
		}
		out = append(out, app.DoctorFinding{Level: level, Message: term.Sentence(term.Tidy(r.Msg)), Hint: hintAction(term.Sentence(term.Tidy(r.Hint))),
			Group: doctorGroupLabel[r.GroupOf()]})
	}
	return out
}

// doctorGroupLabel is the GROUP column of the Doctor section.
var doctorGroupLabel = map[doctor.Group]string{doctor.Required: "Required", doctor.ImageBuilds: "Image Builds", doctor.Optional: "Optional"}

func vmExists(vms []helperipc.VMInfo, name string) bool {
	_, ok := app.VMOfName(vms, name)
	return ok
}

func joinComma(s []string) string {
	out := ""
	for i, x := range s {
		if i > 0 {
			out += ", "
		}
		out += x
	}
	return out
}

func levelStyle(level string) string {
	switch level {
	case "Error":
		return term.AnsiRed
	case "Warning":
		return term.AnsiYellow
	}
	return term.AnsiGreen
}

// trustVMs are the VMs of the Trust section: the current list.
func (m *dashModel) trustVMs() []helperipc.VMInfo { return m.allVMs }

// viewRows is the number of selectable rows of view v.
func (m *dashModel) viewRows(v int) int {
	switch v {
	case viewProjects:
		return len(m.projects)
	case viewAttention:
		return len(m.attention())
	case viewNetActivity:
		return len(m.netRows())
	case viewTrust:
		return len(m.trustVMs())
	case viewVMRules:
		return len(m.ruleVMs())
	}
	return len(m.doctorRows())
}

// doctorRows returns the Doctor checks currently shown (all, or warnings and
// errors only when doctorProblems is set).
func (m *dashModel) doctorRows() []app.DoctorFinding {
	if !m.doctorProblems {
		return m.doctor
	}
	var out []app.DoctorFinding
	for _, f := range m.doctor {
		if f.Level != "OK" {
			out = append(out, f)
		}
	}
	return out
}

func (m *dashModel) doctorCounts() (ok, warn, errCount int) {
	for _, f := range m.doctor {
		switch f.Level {
		case "OK":
			ok++
		case "Warning":
			warn++
		default:
			errCount++
		}
	}
	return ok, warn, errCount
}

// viewCount is the count at the right of the section row.
func (m *dashModel) viewCount() string {
	n := m.viewRows(m.viewSec)
	switch {
	case m.viewSec == viewAttention && m.rep == nil, m.viewSec == viewDoctor && m.doctor == nil,
		m.viewSec == viewNetActivity && m.details == nil, m.viewSec == viewVMRules && !m.polLoaded:
		return "" // not read yet: no count to show
	}
	switch m.viewSec {
	case viewProjects:
		if m.projectPath != "" || m.projects == nil {
			return ""
		}
		return fmt.Sprintf("%d %s", n, term.Plural(n, "project", "projects"))
	case viewAttention:
		return "" // the line above the list counts them (attentionScreen)
	case viewNetActivity:
		return netCounts(m.netRows())
	case viewTrust, viewVMRules:
		if m.listErr != "" {
			// The VMs come from the VM list, which could not be read.
			if !m.loaded {
				return "VM count unknown"
			}
			return fmt.Sprintf("%d %s, last known", n, term.Plural(n, "VM", "VMs"))
		}
		return fmt.Sprintf("%d %s", n, term.Plural(n, "VM", "VMs"))
	}
	return fmt.Sprintf("%d %s", n, term.Plural(n, "check", "checks"))
}

// viewScreen draws the current view in room lines.
func (m *dashModel) viewScreen(w, room int) []string {
	say := func(s, style string) []string { return []string{m.fit([]seg{{" " + s, style}}, w, false, "")} }
	v := m.viewSec
	n := m.viewRows(v)
	m.viewSel[v] = max(min(m.viewSel[v], n-1), 0)
	sel := m.viewSel[v]
	switch v {
	case viewProjects:
		return m.projectScreen(w, room)
	case viewAttention:
		return m.attentionScreen(w, room)
	case viewVMRules:
		return m.vmRulesScreen(w, room)
	case viewNetActivity:
		return m.netActivityScreen(w, room)
	case viewTrust:
		switch {
		case !m.loaded && m.listErr != "":
			return say(m.listErr, term.AnsiYellow)
		case !m.loaded:
			return say(m.loading(), "")
		case n == 0:
			return say("No VMs", term.AnsiDim)
		}
		var cells [][]tcell
		for _, vm := range m.trustVMs() {
			cells = append(cells, m.trustRow(vm))
		}
		return m.table([]tcol{{head: "NAME", mid: true}, {head: "STATE"}, {head: "CHANNEL"}, {head: "TPM"}, {head: "E2E"}, {head: "SCRATCH", drop: 2},
			{head: "INSPECT", drop: 1}, {head: "ATTEST", last: true}}, cells, sel, w, room)
	}
	switch {
	case m.doctor == nil && m.doctorErr != "":
		return say(m.doctorErr, term.AnsiYellow)
	case m.doctor == nil:
		return say(m.loading(), "")
	}
	okCount, warnCount, errCount := m.doctorCounts()
	segs := []seg{
		{fmt.Sprintf(" %d passed", okCount), term.AnsiGreen},
		{" · ", term.AnsiDim},
		{fmt.Sprintf("%d %s", warnCount, term.Plural(warnCount, "warning", "warnings")), func() string {
			if warnCount > 0 {
				return term.AnsiYellow
			}
			return term.AnsiDim
		}()},
		{" · ", term.AnsiDim},
		{fmt.Sprintf("%d %s", errCount, term.Plural(errCount, "error", "errors")), func() string {
			if errCount > 0 {
				return term.AnsiRed
			}
			return term.AnsiDim
		}()},
	}
	if m.doctorProblems {
		segs = append(segs, seg{fmt.Sprintf(" · Problems only (%d passed hidden)", okCount), term.AnsiDim})
	}
	summary := m.fit(segs, w, false, "")
	rows := m.doctorRows()
	if len(rows) == 0 {
		msg := "No host checks reported"
		if m.doctorProblems && okCount > 0 {
			msg = fmt.Sprintf("No warnings or errors (%d passed hidden — press f to show all)", okCount)
		}
		return []string{summary, m.fit([]seg{{" " + msg, term.AnsiDim}}, w, false, "")}
	}
	var cells [][]tcell
	for _, f := range rows {
		cells = append(cells, []tcell{{f.Group, ""}, {f.Level, levelStyle(f.Level)}, {term.Clean(f.Message), ""}})
	}
	text := ""
	hasHint := false
	if sel < len(rows) {
		text = rows[sel].Message
		if h := rows[sel].Hint; h != "" && rows[sel].Level != "OK" {
			text += ". " + h
			hasHint = true
		}
	}
	body := m.withDetail(w, max(room-1, 1), text, hasHint, func(room int) []string {
		return m.table([]tcol{{head: "GROUP", drop: 1}, {head: "LEVEL"}, {head: "CHECK", last: true}}, cells, sel, w, room)
	})
	return append([]string{summary}, body...)
}

// trustRow is one VM in the Trust section: each protection as the VM
// reports it now, green when it holds, and the last attestation of this
// session.
func (m *dashModel) trustRow(v helperipc.VMInfo) []tcell {
	st := app.State(v)
	if st == helperipc.StateStopped {
		return []tcell{{v.Name, term.AnsiBold}, {app.Shown(st), term.AnsiDim}, {"-", term.AnsiDim}, {"-", term.AnsiDim}, {"-", term.AnsiDim}, {"-", term.AnsiDim}, {"-", term.AnsiDim}, {"-", term.AnsiDim}}
	}
	cell := func(val string, good bool) tcell {
		if good {
			return tcell{app.Shown(app.Dash(val)), term.AnsiGreen}
		}
		return tcell{app.Shown(app.Dash(val)), term.AnsiYellow}
	}
	att := tcell{"Not Checked", term.AnsiDim}
	if a, ok := m.attestOf(v); ok {
		att = tcell{"Passed " + m.set.clock(a.at), term.AnsiGreen}
		if !a.ok {
			att = tcell{"Failed " + m.set.clock(a.at), term.AnsiRed}
		}
	}
	return []tcell{{v.Name, term.AnsiBold}, {app.Shown(st), ""},
		cell(v.Channel, v.Channel == "secure"),
		cell(v.TPM, v.TPM == helperipc.TPMMeasured),
		cell(app.E2E(v), v.EndToEnd == helperipc.EndToEndOn),
		cell(v.Scratch, v.Scratch != helperipc.ScratchPlain),
		cell(v.Inspect, v.Inspect != helperipc.InspectOff),
		att}
}

// viewKey handles keys on a view.
func (m *dashModel) viewKey(k dashKey) *app.DashAction {
	if m.viewSec == viewProjects {
		return m.projectKey(k)
	}
	k, handled, act := m.globalKey(k)
	if handled {
		return act
	}
	// The list may have shrunk since it was drawn: act on a row that is there.
	m.viewSel[m.viewSec] = max(min(m.viewSel[m.viewSec], m.viewRows(m.viewSec)-1), 0)
	switch k.code {
	case keyUp, keyDown, keyPgUp, keyPgDn, keyHome, keyEnd:
		moveSel(&m.viewSel[m.viewSec], m.viewRows(m.viewSec), k.code)
	case keyEnter:
		switch m.viewSec {
		case viewAttention:
			return m.attentionOpen()
		case viewVMRules:
			return m.vmRulesKey(k)
		case viewNetActivity:
			return m.netDetail()
		}
	case keyRune:
		if k.r == 'r' {
			return m.viewAction(m.viewSec)
		}
		switch m.viewSec {
		case viewVMRules:
			return m.vmRulesKey(k)
		case viewNetActivity:
			switch k.r {
			case 'f':
				m.netFilter()
			case 'x':
				if m.netFilterNote() != "" {
					m.showNetOnly("", "", false)
				}
			}
			return nil
		case viewDoctor:
			if k.r == 'f' {
				m.doctorProblems = !m.doctorProblems
				m.viewSel[viewDoctor] = 0
			}
			return nil
		}
		if m.viewSec == viewAttention {
			switch k.r {
			case 'p':
				return m.chooseScope()
			case 'f':
				return m.chooseAttnView()
			case 'i':
				return m.affectedVMs()
			}
		}
	}
	return nil
}

// attentionOpen opens the list of the selected finding's resource and
// selects it.
func (m *dashModel) attentionOpen() *app.DashAction {
	items := m.attention()
	i := m.viewSel[viewAttention]
	if i < 0 || i >= len(items) || items[i].Screen < 0 {
		return nil
	}
	if k := items[i].Kind; k == "Project" || k == "Member" {
		// The project's own page: its check and members.
		m.pushBack()
		m.gotoSection(screenHome, sectionIndex(screenHome, "Projects"))
		return m.openProject(m.scope.path)
	}
	return m.jump(items[i])
}

// jump opens the section that lists item's resource and selects it: at once
// from the list the dashboard has, else when the read the section starts
// arrives, unless a key was pressed in the meantime. It remembers the way
// back. Every jump from Home goes through here.
func (m *dashModel) jump(item app.AttnItem) *app.DashAction {
	s := sectionIndex(item.Screen, item.Section)
	if s < 0 {
		return nil
	}
	m.pushBack()
	if (item.Kind == "Machine" || item.Screen == screenMachines) && m.filter != "" {
		m.filter = ""
	}
	a := m.gotoSection(item.Screen, s)
	if a != nil && item.Screen != screenHome && m.mode != modeHost && item.Key != "" && !m.selectAttention(item) {
		a.Attention = &item
		m.pendingJump = &item
	}
	return a
}

// selectAttention resolves a row by identity. Refreshes keep that selection.
func (m *dashModel) selectAttention(item app.AttnItem) bool {
	var keys []string
	var selected *int
	switch m.mode {
	case modeList:
		keys = keysOf(m.vms, func(v helperipc.VMInfo) string { return v.Name })
		selected = &m.sel
	case modePolicies:
		keys = keysOf(m.polFiles, func(f app.PolFile) string { return f.Path })
		selected = &m.polSel
	case modeStorage:
		keys = m.stKeys(m.stSec)
		if m.stSec == stKernels && m.stor != nil {
			keys = keysOf(m.stor.Kernels, func(k app.KernelInfo) string { return k.Kind })
		}
		selected = &m.stSel[m.stSec]
	case modeNet:
		switch m.netSec {
		case secRoutes:
			// A jump shows the route whatever the list showed before.
			m.routeShow, m.routeVM = routeAll, ""
			keys = keysOf(m.routeRows(), routeKey)
		case secHost:
			keys = keysOf(m.hostRows(), hostKey)
		case secForwards:
			keys = keysOf(m.fwds, fwdKey)
		}
		selected = &m.netSel[m.netSec]
	case modeSecrets:
		keys = keysOf(m.secrets, func(s helperipc.TypedSecretInfo) string { return s.Name })
		selected = &m.secSel
	default:
		return false
	}
	if i := slices.Index(keys, item.Key); i >= 0 {
		*selected = i
		return true
	}
	return false
}

func (m *dashModel) attentionKeys() []string {
	return keysOf(m.attnList(), finding.id)
}

func (m *dashModel) finishAttention(item app.AttnItem) {
	if m.pendingJump == nil || *m.pendingJump != item {
		return // a key was pressed since: the user's place stays
	}
	m.pendingJump = nil
	g, i := m.place()
	if g != item.Screen || screenSections[g][i].name != item.Section {
		return
	}
	if !m.selectAttention(item) {
		m.say("Could not find "+item.Name+" in this list", true)
	}
}

// withDetail draws a table in the room left under the selected row's full
// text, wrapped over up to three lines, when that text may not fit the table's
// last column. build draws the table for the room it is given.
func (m *dashModel) withDetail(w, room int, text string, always bool, build func(room int) []string) []string {
	text = strings.TrimSpace(term.Clean(text))
	if text == "" || (!always && textCells(text) <= w-45) {
		return build(room)
	}
	why := wrapText(text, max(w-2, 20))
	if len(why) > 3 {
		why = why[:3]
	}
	troom := room - len(why) - 1
	if troom < 4 {
		return build(room)
	}
	out := build(troom)
	for len(out) < troom {
		out = append(out, "")
	}
	out = append(out, "")
	for _, l := range why {
		out = append(out, m.fit([]seg{{" " + l, term.AnsiDim}}, w, false, ""))
	}
	return out
}

// hintAction is what a doctor hint says to do, without the command that
// follows it: "Load the module: sudo modprobe x" gives "Load the module".
func hintAction(h string) string {
	h = strings.TrimSpace(h)
	if i := strings.Index(h, ": "); i > 0 {
		return h[:i]
	}
	for _, c := range []string{"sudo ", "apt ", "dnf ", "pacman ", "scuro ", "/"} {
		if strings.HasPrefix(h, c) {
			return ""
		}
	}
	return h
}
