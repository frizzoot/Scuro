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
	return m.padBetweenSurface(left, right, w, surfCanvas)
}

func (m *dashModel) padBetweenSurface(left, right []seg, w int, surf surfaceRole) string {
	width := segWidth
	l, r := width(left), width(right)
	fitRow := func(segs []seg) string {
		if surf != surfCanvas && m.themeOn() {
			return m.fitSurface(segs, w, true, surf)
		}
		return m.fit(segs, w, false, "")
	}
	if r == 0 || l+r+2 > w {
		return fitRow(left)
	}
	out := append(append([]seg{}, left...), seg{strings.Repeat(" ", w-l-r-1), ""})
	return fitRow(append(out, right...))
}

// headerLine is the top row: the title, a notice in read-only mode, and at the
// right edge the host, the user and when the VM list was last read.
func (m *dashModel) headerLine(w int) string {
	fitHdr := func(segs []seg) string {
		if m.themeOn() {
			return m.fitSurface(segs, w, true, surfChrome)
		}
		return m.fit(segs, w, false, "")
	}
	if w < 60 {
		if m.controlErr != "" {
			return fitHdr([]seg{{" CONTROL STATUS UNKNOWN", term.AnsiYellow}})
		}
		if m.control != nil {
			if s := app.ControlSummary(m.control); s != "" {
				return fitHdr([]seg{{" CONTROL: " + s, term.AnsiYellow}})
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
			return m.padBetweenSurface(left, tail, w, surfChrome)
		}
	}
	return fitHdr(left)
}

// tabLine numbers and names the screens; when themed, the current screen gets
// a filled tab on surfChrome; without a theme it stays in square brackets.
func (m *dashModel) tabLine(w int) string {
	segs, _, hits := m.tabLayout(w)
	m.tabHits = hits
	if m.themeOn() {
		return m.fitSurface(segs, w, true, surfChrome)
	}
	return m.fit(segs, w, false, "")
}

// tabSegs draws the tabs and says where the current one starts.
func (m *dashModel) tabSegs() (segs []seg, start int) {
	segs, start, _ = m.tabLayout(max(m.w, 20))
	return segs, start
}

func (m *dashModel) tabLayout(room int) (segs []seg, start int, hits []hitSpan) {
	cur := m.screen()
	themed := m.themeOn()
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
		var tok string
		var style string
		if i == cur {
			start = at
			if themed {
				tok = " " + text + " "
				style = stPillSelect + term.AnsiBold + term.AnsiBrightWhite
			} else {
				tok = "[" + text + "]"
				style = term.AnsiBold + term.AnsiBrightCyan
			}
		} else {
			tok = l.pad + text + l.pad
			style = term.AnsiDim + term.AnsiCyan
		}
		tw := textCells(tok)
		if at+tw <= room {
			hits = append(hits, hitSpan{start: at, end: at + tw, idx: i})
		}
		segs = append(segs, seg{tok, style}, seg{" ", ""})
		at += tw + 1
	}
	return segs, start, hits
}

// contextLine is the third row: the sections of the current screen, at the left edge.
func (m *dashModel) contextLine(w int) string {
	g, cur := m.place()
	m.secHits = nil
	indent := 1
	var left, right []seg
	switch {
	case m.headerMode() == modeInfo || m.headerMode() == modeLogs:
		left, m.secHits = m.detailTabsWithHits(indent, w) // one VM: its name and the sections of its details
	case m.inPage():
		left = []seg{{m.position(), term.AnsiBold + term.AnsiBrightCyan}}
	case g == screenMachines:
		right = append(m.sectionAge(), seg{m.sectionCount(), term.AnsiDim})
		if m.filter != "" {
			right = append([]seg{{"Filter ", term.AnsiDim}, {term.Clean(m.filter), term.AnsiBrightCyan}, {" · ", term.AnsiDim}}, right...)
		}
		withCounts, hitsWithCounts := m.machineFilterLayout(cur, indent, w, true)
		plain, hitsPlain := m.machineFilterLayout(cur, indent, w, false)
		left, m.secHits = plain, hitsPlain
		if indent+segWidth(withCounts)+segWidth(right)+2 <= w {
			left, m.secHits = withCounts, hitsWithCounts
		}
		if strip := m.hostStripSegs(); strip != nil {
			// The host's use goes first when the row is too narrow for it.
			if full := append(append(strip, seg{" · ", term.AnsiDim}), right...); indent+segWidth(left)+segWidth(full)+2 <= w {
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
			full, _ := m.sectionTabsLayout(g, cur, " ", indent, w, false)
			if indent+segWidth(full)+segWidth(right)+2 > w {
				right = []seg{{m.scopeLabel(), term.AnsiBold + term.AnsiBrightCyan}}
			}
			left, m.secHits = m.sectionBarLayout(g, cur, indent, w, right, true)
		} else {
			left, m.secHits = m.sectionBarLayout(g, cur, indent, w, right, false)
		}
	default:
		// A screen of one section: nothing to choose, just its count.
		right = append(m.sectionAge(), seg{m.sectionCount(), term.AnsiDim})
	}
	if cue := m.backCue(); cue != nil && indent+segWidth(left)+segWidth(cue)+segWidth(right)+2 <= w {
		right = append(cue, right...)
	}
	// Always at the left edge, in line with the first tab, so the row does not
	// move sideways when the screen changes.
	return m.padBetween(append([]seg{{strings.Repeat(" ", indent), ""}}, left...), right, w)
}

func (m *dashModel) sectionLabel(g, i int, withCounts bool) string {
	s := screenSections[g][i]
	if !withCounts {
		return s.name
	}
	switch g {
	case screenHome:
		switch s.key {
		case "attention":
			if m.rep != nil && m.repErr == "" {
				if n := m.attnTally()[attnAll]; n > 0 {
					return fmt.Sprintf("%s (%d)", s.name, n)
				}
			}
		case "projects":
			if m.homeIndexRead && len(m.homeIndex) > 0 {
				return fmt.Sprintf("%s (%d)", s.name, len(m.homeIndex))
			}
		}
	case screenHost:
		if s.key == "doctor" && m.doctorAllClear() {
			return s.name + " ✓"
		}
	}
	return s.name
}

// doctorAllClear reports true only when Doctor has a fresh, complete read with
// zero warnings and zero errors.
func (m *dashModel) doctorAllClear() bool {
	if m.doctor == nil || m.doctorErr != "" {
		return false
	}
	at, ok := m.readAt[opDoctor]
	if !ok {
		return false
	}
	limit := max(3*m.refreshEvery(), pollEvery[opDoctor]+2*m.refreshEvery())
	if !m.now.IsZero() && m.now.Sub(at) > limit {
		return false
	}
	_, warn, errCount := m.doctorCounts()
	return warn == 0 && errCount == 0
}

func (m *dashModel) sectionTabsLayout(g, cur int, pad string, indent, w int, withCounts bool) ([]seg, []hitSpan) {
	secs := screenSections[g]
	themed := m.themeOn()
	var left []seg
	var hits []hitSpan
	at := indent
	for i := range secs {
		name := m.sectionLabel(g, i, withCounts)
		var tok, style string
		if i == cur {
			if themed {
				tok = " " + name + " "
				style = term.AnsiBold + term.AnsiBrightCyan + "\033[4m"
			} else {
				tok = "[" + name + "]"
				style = term.AnsiBold + term.AnsiBrightCyan
			}
		} else {
			tok = pad + name + pad
			style = term.AnsiDim + term.AnsiCyan
		}
		tw := textCells(tok)
		if at+tw <= w {
			hits = append(hits, hitSpan{start: at, end: at + tw, idx: i})
		}
		left = append(left, seg{tok, style}, seg{" ", ""})
		at += tw + 1
	}
	return left, hits
}

// sectionBarLayout renders the section tabs for screen g, dropping optional
// counts first, then tightening spacing, and finally falling back to a compact
// active-section bar ("← [Name] →") when the terminal is too narrow.
func (m *dashModel) sectionBarLayout(g, cur, indent, w int, reserve []seg, keepReserve bool) ([]seg, []hitSpan) {
	secs := screenSections[g]
	need := func(left []seg, withReserve bool) int {
		n := indent + segWidth(left)
		if withReserve && len(reserve) > 0 {
			n += segWidth(reserve) + 2
		}
		return n
	}
	for _, withCounts := range []bool{true, false} {
		for _, pad := range []string{" ", ""} {
			cand, hits := m.sectionTabsLayout(g, cur, pad, indent, w, withCounts)
			if need(cand, len(reserve) > 0) <= w {
				return cand, hits
			}
		}
	}
	if !keepReserve {
		for _, withCounts := range []bool{true, false} {
			for _, pad := range []string{" ", ""} {
				cand, hits := m.sectionTabsLayout(g, cur, pad, indent, w, withCounts)
				if need(cand, false) <= w {
					return cand, hits
				}
			}
		}
	}
	var compact []seg
	var hits []hitSpan
	at := indent
	if cur > 0 {
		tok := "← "
		tw := textCells(tok)
		if at+tw <= w {
			hits = append(hits, hitSpan{start: at, end: at + tw, idx: -1})
		}
		compact = append(compact, seg{tok, term.AnsiDim + term.AnsiCyan})
		at += tw
	}
	active := "[" + secs[cur].name + "]"
	activeStyle := term.AnsiBold + term.AnsiBrightCyan
	if m.themeOn() {
		active = " " + secs[cur].name + " "
		activeStyle = term.AnsiBold + term.AnsiBrightCyan + "\033[4m"
	}
	aw := textCells(active)
	if at+aw <= w {
		hits = append(hits, hitSpan{start: at, end: at + aw, idx: cur})
	}
	compact = append(compact, seg{active, activeStyle})
	at += aw
	if cur < len(secs)-1 {
		tok := " →"
		tw := textCells(tok)
		if at+tw <= w {
			hits = append(hits, hitSpan{start: at, end: at + tw, idx: -2})
		}
		compact = append(compact, seg{tok, term.AnsiDim + term.AnsiCyan})
		at += tw
	}
	compact = append(compact, seg{" ", ""})
	return compact, hits
}

// headerMode is the mode the header describes: help and a question show where
// they were opened.
func (m *dashModel) headerMode() dashMode {
	switch m.mode {
	case modeHelp:
		return m.helpBack
	case modeConfirm:
		return m.confirmBack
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

// machineFilterLayout draws the Machines views as a filter with optional counts
// (Active = running + paused) and records exact clickable cell spans.
func (m *dashModel) machineFilterLayout(cur, indent, w int, withCounts bool) ([]seg, []hitSpan) {
	segs := []seg{{"Show ", term.AnsiDim}}
	var hits []hitSpan
	at := indent + textCells("Show ")

	var activeN, stoppedN, allN int
	haveCounts := withCounts && m.loaded && m.listErr == ""
	if haveCounts {
		for _, v := range m.allVMs {
			if !m.matches(v) {
				continue
			}
			allN++
			if app.State(v) == helperipc.StateStopped {
				stoppedN++
			} else {
				activeN++
			}
		}
	}
	for i, s := range screenSections[screenMachines] {
		if i > 0 {
			segs = append(segs, seg{"  ", ""})
			at += 2
		}
		label := s.name
		if haveCounts {
			switch s.sub {
			case listRunning:
				label = fmt.Sprintf("%s (%d)", s.name, activeN)
			case listAll:
				if m.listFull || stoppedN > 0 {
					label = fmt.Sprintf("%s (%d)", s.name, allN)
				}
			case listStopped:
				if m.listFull || stoppedN > 0 {
					label = fmt.Sprintf("%s (%d)", s.name, stoppedN)
				}
			}
		}
		var tok, style string
		if i == cur {
			tok = "● " + label
			style = term.AnsiBold + term.AnsiBrightCyan
		} else {
			tok = "○ " + label
			style = term.AnsiDim + term.AnsiCyan
		}
		tw := textCells(tok)
		if at+tw <= w {
			hits = append(hits, hitSpan{start: at, end: at + tw, idx: i})
		}
		segs = append(segs, seg{tok, style})
		at += tw
	}
	return segs, hits
}

// detailTabsWithHits is detailTabs in w columns. When all sections do not
// fit, the row names the current one, with an arrow to each neighbour.
func (m *dashModel) detailTabsWithHits(indent, w int) ([]seg, []hitSpan) {
	segs := m.detailTabs()
	var hits []hitSpan
	at := indent
	if indent+segWidth(segs)-2 > w {
		segs = append(segs[:2:2], seg{"←", term.AnsiDim + term.AnsiCyan}, seg{" ", ""},
			seg{"[" + detailNames[m.detailSec()] + "]", term.AnsiBold + term.AnsiBrightCyan}, seg{" ", ""}, seg{"→", term.AnsiDim + term.AnsiCyan})
		for _, sg := range segs {
			tw := textCells(sg.s)
			switch sg.s {
			case "←":
				hits = append(hits, hitSpan{start: at, end: at + tw + 1, idx: -1})
			case "→":
				hits = append(hits, hitSpan{start: at - 1, end: at + tw, idx: -2})
			}
			at += tw
		}
		return segs, hits
	}
	for _, sg := range segs {
		tw := textCells(sg.s)
		trimmed := strings.TrimSpace(strings.Trim(sg.s, "[]"))
		for i, name := range detailNames {
			if trimmed == name && at+tw <= w {
				hits = append(hits, hitSpan{start: at, end: at + tw, idx: i})
				break
			}
		}
		at += tw
	}
	return segs, hits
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
