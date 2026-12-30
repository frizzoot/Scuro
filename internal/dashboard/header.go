package dashboard

import (
	"fmt"
	"path/filepath"
	"strings"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// counts says how many VMs run, are paused and are stopped, whatever part of
// them the current section and filter show.
func (m *dashModel) counts() string {
	if m.listErr != "" {
		return "VM count unknown"
	}
	var run, pau, stop int
	for _, v := range m.allVMs {
		switch app.State(v) {
		case helperipc.StatePaused:
			pau++
		case helperipc.StateStopped:
			stop++
		default:
			run++
		}
	}
	s := fmt.Sprintf("%d running", run)
	if pau > 0 {
		s += fmt.Sprintf(", %d paused", pau)
	}
	if m.listSec != listRunning {
		s += fmt.Sprintf(", %d stopped", stop)
	}
	return s
}

// titleLine is the heading of a block: a bold title, a rule, and a dim note at
// the right edge (left out when the window is too narrow for it).
func (m *dashModel) titleLine(title, note string, w int) string {
	left := textCells(title) + 2 // " title "
	if note != "" && left+textCells(note)+6 > w {
		note = ""
	}
	right := 0
	if note != "" {
		note = " " + note + " "
		right = textCells(note) + 1
	}
	segs := []seg{{" " + title + " ", term.AnsiBold + term.AnsiBrightBlue}, {strings.Repeat("─", max(0, w-left-right-1)), term.AnsiDim}}
	if note != "" {
		segs = append(segs, seg{note, term.AnsiDim})
	}
	return m.fit(segs, w, false, "")
}

// position names where you are: the screen, then the VM or file and the page
// when one is open ("Machines › web › Details").
func (m *dashModel) position() string {
	g, i := m.place()
	p := screenNames[g]
	if secs := screenSections[g]; len(secs) > 1 {
		p += " › " + secs[i].name
	}
	switch m.headerMode() {
	case modeLaunch:
		if m.runBack == modeView && m.viewSec == viewProjects && m.projectPath != "" {
			if name := m.openProjectName(); name != "" {
				return p + " › " + term.Clean(name) + " › New VM"
			}
		}
		p = screenNames[g] + " › New VM"
	case modeVault:
		p += " › " + term.Clean(m.vaultName)
	case modeInfo, modeLogs:
		p += " › " + term.Clean(m.detailVM()) + " › " + detailNames[m.detailSec()]
	case modePolicy:
		if f, ok := m.pickedPolicy(); ok {
			p += " › " + term.Clean(m.fileTag(f))
		}
	case modeSecret:
		if s, ok := m.pickedSecret(); ok {
			p += " › " + term.Clean(s.Name)
		}
	case modeView:
		if m.viewSec == viewProjects && m.projectPath != "" {
			if name := m.openProjectName(); name != "" {
				p += " › " + term.Clean(name)
			}
		}
	case modeMessages:
		if m.actDetail != 0 {
			p += " › Details"
		}
	}
	return p
}

// openProjectName returns the display name of the currently open project, if any.
func (m *dashModel) openProjectName() string {
	if m.projectDetail != nil && m.projectDetail.Name != "" {
		return m.projectDetail.Name
	}
	for _, list := range [][]app.ProjectResult{m.projects, m.homeIndex, m.opened} {
		for _, p := range list {
			if p.Path == m.projectPath && p.Name != "" {
				return p.Name
			}
		}
	}
	if m.projectPath != "" {
		return filepath.Base(m.projectPath)
	}
	return ""
}

// The header is always three rows, so nothing jumps when you change screen:
//
//	Scuro Dashboard                                  host H · user U · refreshed T
//	 1 Machines  [2 Network]  3 Storage  4 Policies  5 Host  6 Activity
//	 [Routes]  Host Access  Forwards                                  4 routes
//
// The third row starts at the left edge on every screen: the sections of the
// screen, or, inside a page (a VM's details, a policy), where you are.
func (m *dashModel) headerLines(w int) []string {
	return []string{m.headerLine(w), m.tabLine(w), m.contextLine(w)}
}

// padBetween puts left and right on one row of width w, the right one against
// the right edge; the right one is left out when they do not both fit.
// segWidth is the columns the segments take.
func segWidth(s []seg) int {
	n := 0
	for _, x := range s {
		n += textCells(term.Clean(x.s))
	}
	return n
}

func (m *dashModel) padBetween(left, right []seg, w int) string {
	width := segWidth
	l, r := width(left), width(right)
	if r == 0 || l+r+2 > w {
		return m.fit(left, w, false, "")
	}
	out := append(append([]seg{}, left...), seg{strings.Repeat(" ", w-l-r-1), ""})
	return m.fit(append(out, right...), w, false, "")
}

// headerLine is the top row: the title, a notice in read-only mode, and at the
// right edge the host, the user and when the VM list was last read.
func (m *dashModel) headerLine(w int) string {
	if w < 60 {
		if m.controlErr != "" {
			return m.fit([]seg{{" CONTROL STATUS UNKNOWN", term.AnsiYellow}}, w, false, "")
		}
		if m.control != nil {
			if s := app.ControlSummary(m.control); s != "" {
				return m.fit([]seg{{" CONTROL: " + s, term.AnsiYellow}}, w, false, "")
			}
		}
	}
	at := m.listAt
	if g, _ := m.place(); g == screenHome && (m.mode == modeInventory || m.mode == modeView && m.viewSec == viewAttention) && !m.reportAt().IsZero() {
		at = m.reportAt() // Inventory and Attention show the report: its time
	}
	stale := m.listErr != "" && at == m.listAt
	if at.IsZero() && !stale {
		at = m.now
	}
	left := []seg{{" Scuro Dashboard", term.AnsiBold + term.AnsiBrightWhite}}
	if m.controlErr != "" {
		left = append(left, seg{"   CONTROL STATUS UNKNOWN", term.AnsiYellow})
	} else if s := app.ControlSummary(m.control); m.control != nil && s != "" {
		left = append(left, seg{"   " + s, term.AnsiYellow})
	}
	switch {
	case m.idleLocked:
		left = append(left, seg{"   READ ONLY (IDLE)", term.AnsiYellow})
	case m.readOnly:
		left = append(left, seg{"   READ ONLY", term.AnsiYellow})
	}
	clock := m.set.clock(at)
	refreshed := "Refreshed "
	if stale {
		// The VM list could not be read: the time is the last read that
		// worked, or none.
		refreshed = "Last Read "
		if at.IsZero() {
			refreshed, clock = "Not Read", ""
		}
	}
	label := func(t string) seg { return seg{t, term.AnsiDim} }
	dot := seg{" · ", term.AnsiDim}
	// The facts at the right edge, most to least: host, user and time with
	// their names; the time with its name; the time alone.
	var tails [][]seg
	if m.hostName != "" {
		tails = append(tails, []seg{label("Host "), {m.hostName, term.AnsiBold + term.AnsiBrightWhite}, dot,
			label("User "), {m.userName, term.AnsiBrightBlue}, dot, label(refreshed), {clock, ""}})
	}
	tails = append(tails, []seg{label(refreshed), {clock, ""}}, []seg{{clock, ""}})
	for _, tail := range tails {
		n := 0
		for _, x := range tail {
			n += textCells(term.Clean(x.s))
		}
		if max(len(" Scuro Dashboard   READ ONLY (IDLE)"), segWidth(left))+n+3 <= w {
			return m.padBetween(left, tail, w)
		}
	}
	return m.fit(left, w, false, "")
}

// tabLine numbers and names the screens; the current one is bold, light and
// in square brackets so that it shows without colour.
func (m *dashModel) tabLine(w int) string {
	segs, _ := m.tabSegs()
	return m.fit(segs, w, false, "")
}

// tabSegs draws the tabs and says where the current one starts. A narrow
// window first gets the tabs one space apart, and only then shows the other
// screens by their key alone; the screen showing always keeps its name.
func (m *dashModel) tabSegs() (segs []seg, start int) {
	cur := m.screen()
	type layout struct {
		pad     string
		keyOnly bool // screens other than the current one show their key only
	}
	label := func(l layout, i int) string {
		if l.keyOnly && i != cur {
			return screenKey(i)
		}
		return screenKey(i) + " " + screenNames[i]
	}
	width := func(l layout) int {
		n := 1
		for i := range screenNames {
			n += textCells(label(l, i)) + 1
			if i == cur {
				n += 2
			} else {
				n += 2 * len(l.pad)
			}
		}
		return n - 1
	}
	room := max(m.w, 20)
	ways := []layout{{" ", false}, {"", false}, {"", true}}
	l := ways[len(ways)-1]
	for _, w := range ways {
		if width(w) <= room {
			l = w
			break
		}
	}
	segs = []seg{{" ", ""}}
	at := 1
	for i := range screenNames {
		text := label(l, i)
		if i == cur {
			start = at
			segs = append(segs, seg{"[" + text + "]", term.AnsiBold + term.AnsiBrightCyan})
			at += textCells(text) + 3
		} else {
			segs = append(segs, seg{l.pad + text + l.pad, term.AnsiDim + term.AnsiCyan})
			at += textCells(text) + 1 + 2*len(l.pad)
		}
		segs = append(segs, seg{" ", ""})
	}
	return segs, start
}

// contextLine is the third row: the sections of the current screen, at the left edge.
func (m *dashModel) contextLine(w int) string {
	g, cur := m.place()
	var left, right []seg
	switch {
	case m.headerMode() == modeInfo || m.headerMode() == modeLogs:
		left = m.detailTabs() // one VM: its name and the sections of its details
	case m.inPage():
		left = []seg{{m.position(), term.AnsiBold + term.AnsiBrightCyan}}
	case g == screenMachines:
		left = m.machineFilterSegs(cur)
		right = append(m.sectionAge(), seg{m.sectionCount(), term.AnsiDim})
		if m.filter != "" {
			right = append([]seg{{"Filter ", term.AnsiDim}, {term.Clean(m.filter), term.AnsiBrightCyan}, {" · ", term.AnsiDim}}, right...)
		}
		if strip := m.hostStripSegs(); strip != nil {
			// The host's use goes first when the row is too narrow for it.
			if full := append(append(strip, seg{" · ", term.AnsiDim}), right...); segWidth(left)+segWidth(full)+2 <= w {
				right = full
			}
		}
	case len(screenSections[g]) > 1:
		right = append(m.sectionAge(), seg{m.sectionCount(), term.AnsiDim})
		if g == screenHome && m.isHomeSection() {
			// The project selection stays in view: it goes last to drop.
			scope := []seg{{m.scopeLabel(), term.AnsiBold + term.AnsiBrightCyan}}
			if c := m.sectionCount(); c != "" {
				scope = append([]seg{{c, term.AnsiDim}, {" · ", term.AnsiDim}}, scope...)
			}
			right = append(m.sectionAge(), scope...)
			full := sectionTabsSegs(screenSections[g], cur, " ")
			if 1+segWidth(full)+segWidth(right)+2 > w {
				right = []seg{{m.scopeLabel(), term.AnsiBold + term.AnsiBrightCyan}}
			}
			left = m.sectionBarSegs(g, cur, w, right, true)
		} else {
			left = m.sectionBarSegs(g, cur, w, right, false)
		}
	default:
		// A screen of one section: nothing to choose, just its count.
		right = append(m.sectionAge(), seg{m.sectionCount(), term.AnsiDim})
	}
	if cue := m.backCue(); cue != nil && segWidth(left)+segWidth(cue)+segWidth(right)+2 <= w {
		right = append(cue, right...)
	}
	// Always at the left edge, in line with the first tab, so the row does not
	// move sideways when the screen changes.
	indent := 1
	return m.padBetween(append([]seg{{strings.Repeat(" ", indent), ""}}, left...), right, w)
}

func sectionTabsSegs(secs []section, cur int, pad string) []seg {
	var left []seg
	for i, s := range secs {
		if i == cur {
			left = append(left, seg{"[" + s.name + "]", term.AnsiBold + term.AnsiBrightCyan})
		} else {
			left = append(left, seg{pad + s.name + pad, term.AnsiDim + term.AnsiCyan})
		}
		left = append(left, seg{" ", ""})
	}
	return left
}

// sectionBarSegs renders the section tabs for screen g, tightening spacing and
// then falling back to a compact active-section bar ("← [Name] →") when the
// terminal is too narrow to show every section label without clipping.
func (m *dashModel) sectionBarSegs(g, cur, w int, reserve []seg, keepReserve bool) []seg {
	secs := screenSections[g]
	need := func(left []seg, withReserve bool) int {
		n := 1 + segWidth(left)
		if withReserve && len(reserve) > 0 {
			n += segWidth(reserve) + 2
		}
		return n
	}
	for _, pad := range []string{" ", ""} {
		cand := sectionTabsSegs(secs, cur, pad)
		if need(cand, len(reserve) > 0) <= w {
			return cand
		}
	}
	if !keepReserve {
		for _, pad := range []string{" ", ""} {
			cand := sectionTabsSegs(secs, cur, pad)
			if need(cand, false) <= w {
				return cand
			}
		}
	}
	var compact []seg
	if cur > 0 {
		compact = append(compact, seg{"← ", term.AnsiDim + term.AnsiCyan})
	}
	compact = append(compact, seg{"[" + secs[cur].name + "]", term.AnsiBold + term.AnsiBrightCyan})
	if cur < len(secs)-1 {
		compact = append(compact, seg{" →", term.AnsiDim + term.AnsiCyan})
	}
	compact = append(compact, seg{" ", ""})
	return compact
}

// headerMode is the mode the header describes: help shows where it was opened.
func (m *dashModel) headerMode() dashMode {
	if m.mode == modeHelp {
		return m.helpBack
	}
	return m.mode
}

// inPage: a page opened from a list is showing (one VM, one policy, New VM,
// Vault details, open Project or Activity details), and the row says where you
// are instead of listing the sections.
func (m *dashModel) inPage() bool {
	switch m.headerMode() {
	case modeInfo, modeLogs, modePolicy, modeSecret, modeLaunch, modeVault:
		return true
	case modeView:
		return m.viewSec == viewProjects && m.projectPath != ""
	case modeMessages:
		return m.actDetail != 0
	}
	return false
}

// sectionCount is the number of things in the current section.
func (m *dashModel) sectionCount() string {
	switch m.baseMode(m.mode) {
	case modeSecrets:
		return fmt.Sprintf("%d %s", len(m.secrets), term.Plural(len(m.secrets), "secret", "secrets"))
	case modeNet:
		return m.netSectionCount()
	case modePolicies:
		if !m.polLoaded {
			return ""
		}
		return fmt.Sprintf("%d %s", len(m.polFiles), term.Plural(len(m.polFiles), "policy", "policies"))
	case modeStorage:
		return m.storageCount()
	case modeHost:
		return m.hostTitle()
	case modeSettings:
		if m.setSec == 1 {
			return "3 controls"
		}
		return fmt.Sprintf("%d settings", len(settingRows))
	case modeView:
		return m.viewCount()
	case modeMessages:
		return m.actCount()
	case modeInventory:
		// Row 1 already shows Refreshed HH:MM:SS from reportAt() when it fits;
		// only repeat the report time here when row 1 could not display it.
		if at := m.reportAt(); !at.IsZero() && m.w < 50 {
			return "Report " + m.set.clock(at)
		}
		return ""
	}
	return m.counts()
}

// sectionSource is the read that fills the section showing.
func (m *dashModel) sectionSource() string {
	switch m.baseMode(m.mode) {
	case modeList:
		return helperipc.OpList
	case modeInventory:
		return opReport
	case modeView:
		return viewSource(m.viewSec)
	case modeNet:
		switch m.netSec {
		case secPeers:
			return opPeerList
		case secForwards:
			return opForwards
		case secLinks:
			return opHost
		}
		return helperipc.OpNetwork
	case modeStorage:
		return opStorage
	case modePolicies:
		return opPolicyScan
	case modeSecrets:
		return helperipc.OpSecretListTyped
	case modeHost:
		return opHost
	}
	return ""
}

// sectionAge warns, at the right of the section row, when the section's
// data was last read longer ago than its reads should take: a read that
// keeps failing or a daemon that stopped answering. Nothing is shown while
// the data is fresh.
func (m *dashModel) sectionAge() []seg {
	src := m.sectionSource()
	at, ok := m.readAt[src]
	if src == "" || !ok {
		return nil
	}
	every := m.refreshEvery()
	limit := max(3*every, pollEvery[src]+2*every)
	if src == opHost && m.netSec == secLinks {
		limit = max(limit, devicesEvery+2*every)
	}
	age := m.now.Sub(at)
	if m.now.IsZero() || age <= limit {
		return nil
	}
	return []seg{{"Last Read " + app.FormatUptime(int64(age.Seconds())) + " Ago", term.AnsiYellow}, {" · ", term.AnsiDim}}
}

// machineFilterSegs draws the Machines views as a filter, not as tabs: one
// list shown three ways, the current one marked with a filled dot (so it reads
// without colour too). Left and Right switch it.
func (m *dashModel) machineFilterSegs(cur int) []seg {
	segs := []seg{{"Show ", term.AnsiDim}}
	for i, s := range screenSections[screenMachines] {
		if i > 0 {
			segs = append(segs, seg{"  ", ""})
		}
		if i == cur {
			segs = append(segs, seg{"● " + s.name, term.AnsiBold + term.AnsiBrightCyan})
		} else {
			segs = append(segs, seg{"○ " + s.name, term.AnsiDim + term.AnsiCyan})
		}
	}
	return segs
}

// netSectionCount is the count of the Network section showing, in its own
// noun, and nothing until the section has been read.
func (m *dashModel) netSectionCount() string {
	n := m.netCount()
	switch m.netSec {
	case secRoutes:
		if !m.netLoaded {
			return ""
		}
		all := m.allRoutes()
		if m.routeFilterNote() != "" {
			return fmt.Sprintf("%d of %d %s", n, len(all), term.Plural(len(all), "route", "routes"))
		}
		s := fmt.Sprintf("%d %s", n, term.Plural(n, "route", "routes"))
		if k := routeNeedsReview(all); k > 0 {
			s += fmt.Sprintf(" · %d %s review", k, term.Plural(k, "needs", "need"))
		}
		return s
	case secHost:
		if !m.netLoaded {
			return ""
		}
		return fmt.Sprintf("%d %s", n, term.Plural(n, "entry", "entries"))
	case secPeers:
		if !m.peersLoaded {
			return ""
		}
		return fmt.Sprintf("%d %s", n, term.Plural(n, "peer", "peers"))
	case secLinks:
		if m.host == nil {
			return ""
		}
		return fmt.Sprintf("%d %s", n, term.Plural(n, "interface", "interfaces"))
	}
	return fmt.Sprintf("%d %s", n, term.Plural(n, "forward", "forwards"))
}
