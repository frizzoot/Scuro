package dashboard

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"scuro/internal/app"
	"scuro/internal/doctor"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// Views gather one question across every kind of thing, where the other
// sections list one kind each: what needs attention (Home), what the router
// refused (Access), how far each VM's protections are proven (Host › Trust),
// and the checks of scuro doctor (Host › Doctor). They only read.

const (
	viewAttention = iota
	viewRefusals
	viewTrust
	viewDoctor
	viewProjects
	viewVMRules
	numViews
)

// Local read operations of the views.
const (
	opDetails = "dashboard-details" // the details of every running VM (refusals)
	opDoctor  = "dashboard-doctor"  // the checks of scuro doctor
)

// viewAction asks for the data of view v.
func (m *dashModel) viewAction(v int) *app.DashAction {
	switch v {
	case viewProjects:
		return &app.DashAction{Req: helperipc.Request{Op: opProjects, Name: m.projectPath}, Local: true}
	case viewAttention:
		return reportAction()
	case viewRefusals:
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
	case viewRefusals:
		return opDetails
	case viewTrust:
		return helperipc.OpList
	case viewVMRules:
		return opPolicyScan
	}
	return opDoctor
}

// readDetails reads the details of every running or paused VM, by name.
// Count unavailable entries so a partial read cannot look like a clean result.
func readDetails(be app.Backend, all bool) (map[string]*helperipc.VMDetail, int, error) {
	resp, err := be(helperipc.Request{Op: helperipc.OpList, All: all})
	if err == nil && resp.Error != "" {
		err = errors.New(resp.Error)
	}
	if err != nil {
		return nil, 0, err
	}
	out := map[string]*helperipc.VMDetail{}
	missing := 0
	for _, v := range resp.VMs {
		if app.State(v) == helperipc.StateStopped {
			continue
		}
		r, err := be(helperipc.Request{Op: helperipc.OpInfo, Name: v.Name})
		if err != nil || r.Error != "" || r.Info == nil {
			missing++
			continue
		}
		out[v.Name] = r.Info
	}
	return out, missing, nil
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

// denialRow is one kind of refusal of one VM: the newest time, how often.
type denialRow struct {
	vm   string
	x    helperipc.DeniedInfo
	n    int
	what string
}

// refusals lists what the router refused, newest first, the same
// destination and reason of one VM counted once.
func (m *dashModel) refusals() []denialRow {
	names := make([]string, 0, len(m.details))
	for n := range m.details {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []denialRow
	for _, name := range names {
		d := m.details[name]
		at := map[string]int{}
		routes := m.routesOf(name)
		for _, x := range d.Denied {
			x.Dest, x.Reason = term.Clean(x.Dest), term.Clean(x.Reason)
			k := x.Dest + "\x00" + x.Reason
			if i, ok := at[k]; ok {
				out[i].n++
				out[i].x.At = max(out[i].x.At, x.At)
				continue
			}
			if (m.refVM != "" && name != m.refVM) || (m.refDest != "" && x.Dest != m.refDest) {
				continue
			}
			at[k] = len(out)
			out = append(out, denialRow{name, x, 1, explainDenial(x, d, name, routes, m.netLoaded)})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].x.At > out[j].x.At })
	return out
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
	case viewRefusals:
		return len(m.refusals())
	case viewTrust:
		return len(m.trustVMs())
	case viewVMRules:
		return len(m.ruleVMs())
	}
	return len(m.doctor)
}

// viewCount is the count at the right of the section row.
func (m *dashModel) viewCount() string {
	n := m.viewRows(m.viewSec)
	switch {
	case m.viewSec == viewAttention && m.rep == nil, m.viewSec == viewDoctor && m.doctor == nil,
		m.viewSec == viewRefusals && m.details == nil, m.viewSec == viewVMRules && !m.polLoaded:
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
	case viewRefusals:
		return fmt.Sprintf("%d %s", n, term.Plural(n, "refusal", "refusals"))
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
	case viewRefusals:
		switch {
		case m.detailsErr != "":
			return say(m.detailsErr, term.AnsiYellow)
		case m.details == nil:
			return say(m.loading(), "")
		}
		var status []string
		if missing := m.detailsMissing; missing > 0 {
			status = say(fmt.Sprintf("Cannot read %d %s. Press r to retry", missing, term.Plural(missing, "VM", "VMs")), term.AnsiYellow)
		}
		if n == 0 {
			if len(status) > 0 {
				return status
			}
			if f := m.refusalFilterNote(); f != "" {
				return say("No recent refusals to show ("+f+"). Press f to show others", term.AnsiDim)
			}
			return say("No recent refusals from running VMs", term.AnsiDim)
		}
		note := "Recent observations · cleared on router restart"
		if f := m.refusalFilterNote(); f != "" {
			note = "Showing " + f + " · " + note
		}
		status = append(status, m.fit([]seg{{" " + note, term.AnsiDim}}, w, false, ""))
		if room <= len(status) {
			return status
		}
		room -= len(status)
		// The table names each refusal; what the selected one means for
		// the VM's policy and routes is written out in full under it.
		rs := m.refusals()
		var why []string
		if rs[sel].what != "" {
			why = wrapText(rs[sel].what, max(w-2, 20))
		}
		var cells [][]tcell
		for _, r := range rs {
			count := ""
			if r.n > 1 {
				count = strconv.Itoa(r.n)
			}
			cells = append(cells, []tcell{{m.set.clock(time.Unix(r.x.At, 0)), term.AnsiDim}, {r.vm, term.AnsiBold}, {r.x.Dest, ""},
				{r.x.Reason, term.AnsiYellow}, {count, term.AnsiDim}})
		}
		troom := room
		if len(why) > 0 && room-len(why)-1 >= 4 {
			troom = room - len(why) - 1
		} else {
			why = nil
		}
		out := m.table([]tcol{{head: "TIME", drop: 1}, {head: "VM"}, {head: "DESTINATION", mid: true}, {head: "REASON"}, {head: "COUNT", drop: 2, last: true}},
			cells, sel, w, troom)
		if len(why) > 0 {
			for len(out) < troom {
				out = append(out, "")
			}
			out = append(out, "")
			for _, l := range why {
				out = append(out, m.fit([]seg{{" " + l, term.AnsiDim}}, w, false, ""))
			}
		}
		return append(status, out...)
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
	var cells [][]tcell
	for _, f := range m.doctor {
		cells = append(cells, []tcell{{f.Group, ""}, {f.Level, levelStyle(f.Level)}, {term.Clean(f.Message), ""}})
	}
	text := ""
	hasHint := false
	if sel < len(m.doctor) {
		text = m.doctor[sel].Message
		if h := m.doctor[sel].Hint; h != "" && m.doctor[sel].Level != "OK" {
			text += ". " + h
			hasHint = true
		}
	}
	return m.withDetail(w, room, text, hasHint, func(room int) []string {
		return m.table([]tcol{{head: "GROUP", drop: 1}, {head: "LEVEL"}, {head: "CHECK", last: true}}, cells, sel, w, room)
	})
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
		case viewRefusals:
			return m.refusalDetail()
		}
	case keyRune:
		if k.r == 'r' {
			return m.viewAction(m.viewSec)
		}
		switch m.viewSec {
		case viewVMRules:
			return m.vmRulesKey(k)
		case viewRefusals:
			if k.r == 'f' {
				m.refusalFilter()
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
	if item.Kind == "Machine" && m.filter != "" {
		m.filter = ""
	}
	a := m.gotoSection(item.Screen, s)
	if a != nil && item.Screen != screenHome && item.Key != "" && !m.selectAttention(item) {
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
