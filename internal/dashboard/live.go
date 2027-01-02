package dashboard

import (
	"fmt"
	"slices"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// Live View is the section of a VM's details that shows one running boot while
// it changes: its state and use, what it asks the network for, its data budget
// and its console log. It only looks. Opening it starts nothing in the VM, and
// closing it stops nothing. The keys that act on the VM are the ones of every
// other section, and a request that the policy refused can lead to the review
// of a read-only rule.
//
// The facts come from the status stream (live_stream.go), which names one boot.
// After a restart the view stays on the boot that ended until the person asks
// for the new one, so a choice made for one boot is never applied to another.

// The layouts. L goes from one to the next (nextLiveLayout).
const (
	liveBalanced      = iota // log and network side by side, or one above the other
	liveFocusNetwork         // the network in full
	liveFocusLog             // the log in full
	liveFocusTerminal        // the terminal in full, while there is one
)

// The divider between the log and the network, in percent of the width.
const (
	liveSplitUsual = 50
	liveSplitStep  = 5
	liveSplitMin   = 30
	liveSplitMax   = 70
)

// liveLogEvery is how often the log is read while it follows.
const liveLogEvery = time.Second

// liveView is what Live View shows.
type liveView struct {
	name, instance string // the boot. instance is "" while the VM does not run
	st             liveStatus

	log     string // the last lines of this boot, already clean
	logErr  string
	logOff  int  // lines scrolled back. The text stays as it is meanwhile
	logAll  bool // log has as many lines as one read gives
	logRead bool // the log was read at least once
	logEnd  bool // log has the last text of a boot that ended

	// While a request is selected the list keeps its rows and their order, so
	// nothing moves under the selection or the pointer. New rows are counted.
	sel  string   // the key of the selected row, or ""
	held []string // the keys on show since then

	hits    []liveHit // the rows as drawn, for a press of the mouse
	logFrom int       // the columns of the log as drawn, for the wheel
	logTo   int
}

// liveHit is one row of the list on the screen.
type liveHit struct {
	row, from, to int
	key           string
}

// liveShown reports that Live View is on screen, also under a question, a
// menu, the help or the messages that were opened from it.
func (m *dashModel) liveShown() bool {
	v := m.mode
	for range 4 {
		switch v {
		case modeConfirm:
			v = m.confirmBack
		case modeText:
			v = m.text.back
		case modeMenu:
			v = m.menu.back
		case modeHelp:
			v = m.helpBack
		case modeMessages:
			v = m.msgBack
		}
	}
	return v == modeInfo && m.infoSec == detLive && m.infoVM != ""
}

// liveTarget is the boot whose stream Live View needs now, or nothing.
func (m *dashModel) liveTarget() (name, instance string) {
	defer m.keepTerminal()
	l := &m.live
	if !m.liveShown() {
		if l.name != "" {
			*l = liveView{}
		}
		return "", ""
	}
	if l.name != m.infoVM {
		*l = liveView{name: m.infoVM}
	}
	// Nothing of a boot is on show yet: it is the one that runs now.
	if l.st.rec.VM == nil && l.st.phase != liveRefused {
		now := m.liveBoot()
		if now != l.instance {
			*l = liveView{name: m.infoVM, instance: now}
		}
	}
	return l.name, l.instance
}

// liveBoot is the boot of the VM that the list has now, "" when it does not
// run.
func (m *dashModel) liveBoot() string {
	if v, ok := app.VMOfName(m.allVMs, m.infoVM); ok && m.liveRuns() {
		return v.Instance
	}
	return ""
}

// liveRuns reports that the list has the VM as running. An older service
// names no boot with it.
func (m *dashModel) liveRuns() bool {
	v, ok := app.VMOfName(m.allVMs, m.infoVM)
	return ok && app.State(v) != helperipc.StateStopped
}

// liveNoAllow is why Live View offers no read-only rule now, or "". While the
// connection is lost it is not certain that the boot on show still runs.
func (m *dashModel) liveNoAllow() string {
	switch m.live.st.phase {
	case liveOn:
		return ""
	case liveOver:
		return "Allow Read-Only is not available, because the VM stopped or restarted."
	}
	return "Allow Read-Only is not available while Live View is not connected."
}

// liveNewBoot reports that the VM runs again after the boot on show ended.
func (m *dashModel) liveNewBoot() bool {
	l := &m.live
	now := m.liveBoot()
	return l.st.phase == liveOver && now != "" && now != l.instance
}

// openLive is w on a VM: its Live View.
func (m *dashModel) openLive() *app.DashAction {
	m.infoSec, m.infoTop = detLive, 0
	return m.openInfo()
}

// liveNews takes the newest state of the stream. When the VM changed its state
// the list is read again, so the keys that act on it are right at once.
func (m *dashModel) liveNews(st liveStatus) *app.DashAction {
	l := &m.live
	was := l.st
	l.st = st
	state := func(s liveStatus) string {
		if s.rec.VM == nil {
			return ""
		}
		return s.rec.VM.State
	}
	if l.sel != "" && !slices.ContainsFunc(m.allLiveRows(), func(r netRow) bool { return r.key() == l.sel }) {
		l.sel, l.held = "", nil // the router let go of it
	}
	if was.rec.VM != nil && (state(was) != state(st) || was.phase != liveOver && st.phase == liveOver) {
		return &app.DashAction{Req: helperipc.Request{Op: helperipc.OpList, All: m.wantAll()}}
	}
	return nil
}

// liveLogAction reads the log of the boot on show, or nil while nothing is to
// be read: the text must not move while the person reads older lines.
func (m *dashModel) liveLogAction() *app.DashAction {
	l := &m.live
	if !m.liveShown() || l.instance == "" {
		return nil
	}
	lines := max(m.h, 5)
	switch {
	case l.logOff > 0 && l.logAll, l.logOff == 0 && l.logEnd:
		return nil
	case l.logOff > 0:
		lines = helperipc.MaxLogLines
	}
	return &app.DashAction{Req: helperipc.Request{Op: helperipc.OpLogs, Name: l.name, Lines: lines, Follow: &helperipc.LogPosition{Instance: l.instance}}}
}

// liveLogRead takes the answer to liveLogAction.
func (m *dashModel) liveLogRead(r dashResult) {
	l, req := &m.live, r.act.Req
	if l.name != req.Name || l.instance != req.Follow.Instance {
		return
	}
	all := req.Lines == helperipc.MaxLogLines
	if l.logOff > 0 && !all {
		return // asked for before the person scrolled
	}
	switch {
	case r.err != nil:
		l.logErr = "Cannot reach the daemon"
	case r.resp.Error != "":
		l.logErr = term.Clean(r.resp.Error)
	default:
		l.log, l.logErr, l.logAll, l.logRead = term.Clean(r.resp.Log), "", all, true
		l.logEnd = r.resp.Follow != nil && r.resp.Follow.Ended
	}
}

// nextLiveLayout is L. With a terminal, the layout that shows only the
// terminal comes before the one of the network.
func (m *dashModel) nextLiveLayout() {
	next := map[int]int{liveBalanced: liveFocusNetwork, liveFocusTerminal: liveFocusNetwork, liveFocusNetwork: liveFocusLog, liveFocusLog: liveBalanced}[m.liveLayout]
	if m.liveLayout == liveBalanced && m.terminal != nil {
		next = liveFocusTerminal
	}
	m.liveLayout = next
}

// liveScrollLeft scrolls the terminal when it shows, else the log.
func (m *dashModel) liveScrollLeft(by int) *app.DashAction {
	if m.terminalShown() {
		m.scrollTerminal(by)
		return nil
	}
	return m.liveScroll(by)
}

// liveScroll moves the log back (positive) or forward. The first step back
// asks for all the lines that one read gives.
func (m *dashModel) liveScroll(by int) *app.DashAction {
	l := &m.live
	before := l.logOff
	l.logOff = max(l.logOff+by, 0) // the drawing stops at the first line
	if l.logOff == 0 {
		l.logAll = false
	}
	if before == 0 != (l.logOff == 0) {
		return m.liveLogAction()
	}
	return nil
}

// allLiveRows are the rows of the network list: what was blocked first, then
// the rest, each newest first.
func (m *dashModel) allLiveRows() []netRow {
	l := &m.live
	n := l.st.rec.Network
	if n == nil {
		return nil
	}
	var d *helperipc.VMDetail
	if m.info != nil && m.infoVM == l.name {
		d = m.info
	}
	rows := m.vmNetRows(l.name, &n.NetActivity, n.Refused, d)
	sortNetRows(rows)
	slices.SortStableFunc(rows, func(x, y netRow) int {
		switch a, b := x.result == resultBlocked, y.result == resultBlocked; {
		case a == b:
			return 0
		case a:
			return -1
		}
		return 1
	})
	return rows
}

// liveRows are the rows on show and how many more there are since a row was
// selected.
func (m *dashModel) liveRows() (rows []netRow, more int) {
	all := m.allLiveRows()
	l := &m.live
	if l.sel == "" {
		return all, 0
	}
	at := make(map[string]int, len(all))
	for i, r := range all {
		at[r.key()] = i
	}
	for _, k := range l.held {
		if i, ok := at[k]; ok {
			rows = append(rows, all[i])
		}
	}
	return rows, len(all) - len(rows)
}

// liveSelect puts the selection on row i of rows, and holds them.
func (m *dashModel) liveSelect(rows []netRow, i int) {
	if len(rows) == 0 {
		m.live.sel, m.live.held = "", nil
		return
	}
	m.live.held = netRowKeys(rows)
	m.live.sel = m.live.held[min(max(i, 0), len(rows)-1)]
}

// liveSelected is the selected row and its place in rows, -1 when none is.
func (m *dashModel) liveSelected(rows []netRow) int {
	if m.live.sel == "" {
		return -1
	}
	return slices.IndexFunc(rows, func(r netRow) bool { return r.key() == m.live.sel })
}

// liveKey handles the keys of Live View. done is false for a key that means
// the same in every section.
func (m *dashModel) liveKey(k dashKey) (act *app.DashAction, done bool) {
	l := &m.live
	r := rune(0)
	if k.code == keyRune {
		r = k.r
	}
	rows, more := m.liveRows()
	sel := m.liveSelected(rows)
	page := max(m.h/2, 1)
	switch {
	case k.code == keyDown || r == 'j':
		m.liveSelect(rows, sel+1)
	case k.code == keyUp || r == 'k':
		switch {
		case sel > 0:
			m.liveSelect(rows, sel-1)
		case sel == 0 && more > 0:
			// Past the first row: the new ones, next to where it is now.
			all := m.allLiveRows()
			at := slices.IndexFunc(all, func(x netRow) bool { return x.key() == l.sel })
			m.liveSelect(all, at-1)
		}
	case k.code == keyHome:
		m.liveSelect(m.allLiveRows(), 0)
	case k.code == keyEnter && m.liveNewBoot():
		*l = liveView{name: l.name, instance: m.liveBoot()}
		return m.liveLogAction(), true
	case k.code == keyEnter && sel >= 0:
		return m.netDetailFor(rows[sel]), true
	case k.code == keyEnter:
		m.liveSelect(rows, 0)
	case k.code == keyEsc && l.sel != "":
		l.sel, l.held = "", nil
	case k.code == keyPgUp:
		return m.liveScrollLeft(page), true
	case k.code == keyPgDn:
		return m.liveScrollLeft(-page), true
	case k.code == keyEnd && m.terminalShown():
		m.scrollTerminal(-m.terminal.frame.Back)
	case k.code == keyEnd:
		return m.liveScroll(-l.logOff), true
	case k.code == keyTab && m.terminalRuns() && !m.readOnly:
		m.typeInTerminal()
	case r == 'x' && m.terminal != nil:
		m.closeTerminal()
	case r == 'O' || r == 'o' && m.liveRuns():
		m.openLiveTerminal(r == 'o')
	case r == 'L':
		m.nextLiveLayout()
	case r == '+' || r == '-':
		if m.liveSplit == 0 {
			m.liveSplit = liveSplitUsual
		}
		step := liveSplitStep
		if r == '-' {
			step = -step
		}
		m.liveSplit = min(max(m.liveSplit+step, liveSplitMin), liveSplitMax)
	case r == 'w':
		m.mode = modeList
		m.leaveLive()
	case k.code == keyEsc || r == 'q' || r == 'i':
		m.mode = modeList
		m.leaveLive()
	default:
		return nil, false
	}
	return nil, true
}

// leaveLive shows the list as its section and filter have it: while Live View
// is open its VM stays listed when it stops.
func (m *dashModel) leaveLive() {
	m.liveTarget()
	if m.loaded {
		m.setVMs(m.allVMs)
	}
}

// liveClick is a press on row y and column x of the screen, both from 0.
func (m *dashModel) liveClick(y, x int) *app.DashAction {
	for _, h := range m.live.hits {
		if y != h.row || x < h.from || x >= h.to {
			continue
		}
		rows, _ := m.liveRows()
		i := slices.IndexFunc(rows, func(r netRow) bool { return r.key() == h.key })
		if i < 0 {
			return nil
		}
		if h.key == m.live.sel {
			return m.netDetailFor(rows[i])
		}
		m.liveSelect(rows, i)
		return nil
	}
	return nil
}

// liveWheel scrolls what is under column x: the log, or the list.
func (m *dashModel) liveWheel(up bool, x int) *app.DashAction {
	if x >= m.live.logFrom && x < m.live.logTo {
		if up {
			return m.liveScrollLeft(3)
		}
		return m.liveScrollLeft(-3)
	}
	code := keyDown
	if up {
		code = keyUp
	}
	act, _ := m.liveKey(dashKey{code: code})
	return act
}

// livePageKeys are the entries of the key line.
func (m *dashModel) livePageKeys() []hk {
	l := &m.live
	rows, more := m.liveRows()
	out := m.terminalKeys()
	if m.terminalTyping() {
		return out
	}
	switch {
	case m.liveNewBoot():
		out = append(out, hk{text: "Enter Watch New Start", short: "Enter Watch"})
	case m.liveSelected(rows) >= 0:
		out = append(out, hk{text: "↑↓ Select", prio: 1}, hk{text: "Enter Details"})
		if more > 0 {
			out = append(out, hk{text: fmt.Sprintf("Home Show %d New", more), short: fmt.Sprintf("Home %d New", more)})
		}
	case len(rows) > 0:
		out = append(out, hk{text: "↑↓ Select"})
	}
	if m.terminalShown() {
		out = append(out, hk{text: "PgUp/PgDn Scroll", prio: 2})
	} else {
		out = append(out, hk{text: "←→ Section"}, hk{text: "PgUp/PgDn Log", prio: 2})
	}
	if m.terminalShown() && m.terminal.frame.Back > 0 || !m.terminalShown() && l.logOff > 0 {
		out = append(out, hk{text: "End Latest"})
	}
	out = append(out, hk{text: "L Layout", prio: 1})
	// The keys that change the VM act on the boot that runs, so they are not
	// offered beside the values of an earlier one.
	if v, ok := app.VMOfName(m.vms, m.infoVM); ok && !m.readOnly && !m.liveNewBoot() {
		if st := app.State(v); st == helperipc.StateRunning || st == helperipc.StatePaused {
			if networkBlocked(v) {
				out = append(out, hk{text: "N Restore Network", short: "N Restore"})
			} else {
				out = append(out, hk{text: "N Block Network", short: "N Block"})
			}
		}
		if m.terminalRuns() {
			// It is one of these already.
		} else if sshPortFor(v.HostPorts) != 0 && app.State(v) == helperipc.StateRunning {
			out = append(out, hk{text: "o " + connectLabel(v), prio: 1})
		} else if canShell(v) {
			out = append(out, hk{text: "O Open Shell", prio: 1})
		}
		out = append(out, vmKeys(3, 4, app.State(v))...)
	}
	return append(out, hk{text: "a Actions", prio: 1}, hk{text: "Esc Back"}, hk{text: hintHelp})
}
