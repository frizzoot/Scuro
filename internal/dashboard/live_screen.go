package dashboard

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// The drawing of Live View: two rows of gauges, one row that always says how
// the connection stands, then the network and the console log. The rows above
// the lists never change their number, so nothing moves when a notice comes.

// liveWide is the narrowest window with the log and the network side by side.
const liveWide = 100

const liveOldService = "The running Scuro service is older than this dashboard and has no live status."

func (m *dashModel) liveScreen(w, room int) []string {
	m.liveTarget()
	l := &m.live
	l.hits, l.logFrom, l.logTo = nil, 0, 0
	if m.terminal != nil {
		m.terminal.caret, m.terminal.box.right = caretPos{}, 0
	}
	say := func(s, style string) []string {
		var out []string
		for _, t := range wrapText(s, w-2) {
			out = append(out, m.fit([]seg{{" " + t, style}}, w, false, ""))
		}
		return out
	}
	name := term.Clean(l.name)
	switch {
	case l.instance == "" && !m.loaded:
		return say(m.loading(), "")
	case l.instance == "" && m.liveRuns():
		return say(liveOldService, term.AnsiYellow)
	case l.instance == "":
		text := name + " does not run. Live View shows a running machine."
		if _, ok := app.VMOfName(m.allVMs, l.name); ok && !m.readOnly {
			text += " Press b to start it."
		}
		return say(text, term.AnsiDim)
	case l.st.phase == liveRefused:
		text := term.Sentence(term.Clean(helperipc.PlainError(l.st.why)))
		if helperipc.IsOldDaemon(helperipc.OpWatch, l.st.why) {
			text = liveOldService
		}
		return say(text, term.AnsiYellow)
	}
	out := m.liveGauges(w)
	if room < 10 {
		out = nil // the lists need the room more
	}
	out = append(out, m.liveNotice(w))
	h := room - len(out)
	top := 3 + len(out) // under the header
	if h < 3 {
		return out
	}
	layout := m.liveLayout
	wide := w >= liveWide
	switch {
	case layout == liveFocusNetwork:
		return append(out, m.liveNetTable(w, h, top)...)
	case layout == liveFocusTerminal, m.terminalShown() && !wide && h < 24:
		l.logTo = w
		return append(out, m.liveTerminalBox(w, h, top, 0)...)
	case layout == liveFocusLog || !wide && h < 8:
		l.logTo = w
		return append(out, m.liveLogBox(w, h)...)
	case !wide:
		rows, _ := m.liveRows()
		// The network gets what it needs, up to half. Beside a terminal it
		// keeps its height, because programs draw again when theirs changes.
		nh := min(max(len(rows)+2, 4), h/2)
		if m.terminalShown() {
			nh = h / 4
		}
		out = append(out, m.liveNetBoxes(w, nh, top, 0)...)
		l.logTo = w
		return append(out, m.liveLeftBox(w, h-nh, top+nh)...)
	}
	lw := m.liveLeftWidth(w)
	rw := w - 2 - lw
	l.logTo = lw
	left := m.liveLeftBox(lw, h, top)
	var right []string
	if b := m.liveBudgetRows(3); len(b) > 0 && h >= len(b)+2+10 {
		right = m.box("DATA BUDGET", "", b, rw, len(b)+m.boxEdge(rw))
	}
	right = append(right, m.liveNetBoxes(rw, h-len(right), top+len(right), lw+2)...)
	for i := range left {
		out = append(out, left[i]+"  "+right[i])
	}
	return out
}

// liveLeftBox draws the terminal, or the console log without one.
func (m *dashModel) liveLeftBox(w, h, top int) []string {
	if m.terminalShown() {
		return m.liveTerminalBox(w, h, top, 0)
	}
	return m.liveLogBox(w, h)
}

// liveLeftWidth is where the divider is. Until the person moves it, a terminal
// gets the 80 columns that most programs expect, if the network keeps a third.
func (m *dashModel) liveLeftWidth(w int) int {
	split := m.liveSplit
	if split == 0 {
		split = liveSplitUsual
	}
	lw := (w - 2) * split / 100
	if m.liveSplit == 0 && m.terminalShown() {
		lw = max(lw, min(80+2*(m.boxEdge(w)-1), (w-2)*2/3))
	}
	return lw
}

// boxRow is one row of a box. key names a row that can be selected.
type boxRow struct {
	segs []seg
	key  string
	sel  bool
}

// boxEdge is how many rows of a box are its title and frame.
func (m *dashModel) boxEdge(w int) int {
	if m.themeOn() && m.fine && w >= 36 {
		return 2
	}
	return 1
}

// box draws a titled block in exactly w columns and h rows, with the look of
// the panels (panelLines). note is at the right of the title.
func (m *dashModel) box(title, note string, rows []boxRow, w, h int) []string {
	return m.boxWith(title, note, rows, w, h, term.AnsiDim)
}

// boxWith is box with another style for its frame.
func (m *dashModel) boxWith(title, note string, rows []boxRow, w, h int, line string) []string {
	edge := m.boxEdge(w)
	framed := edge == 2
	inner := w
	if framed {
		inner = w - 2
	}
	if note != "" {
		note = " " + note + " "
		if textCells(title)+textCells(note)+6 > inner {
			note = ""
		}
	}
	rule := max(0, inner-textCells(title)-textCells(note)-3)
	draw := func(segs []seg) string {
		if m.themeOn() && w >= 28 {
			return m.fitSurface(segs, w, true, surfChrome)
		}
		return m.fit(segs, w, true, "")
	}
	head := []seg{{" " + title + " ", term.AnsiBold + term.AnsiBrightBlue}, {strings.Repeat("─", rule), line}, {note, line}}
	if framed {
		head = []seg{{"╭─ ", line}, {title, term.AnsiBold + term.AnsiBrightBlue}, {" " + strings.Repeat("─", rule), line}, {note, line}, {"╮", line}}
	}
	out := []string{draw(head)}
	for i := range max(h-edge, 0) {
		var r boxRow
		if i < len(rows) {
			r = rows[i]
		}
		segs := ellipsis(r.segs, inner)
		if pad := inner - segWidth(segs); pad > 0 {
			segs = append(segs[:len(segs):len(segs)], seg{strings.Repeat(" ", pad), ""})
		}
		switch {
		case r.sel && !m.themeOn():
			out = append(out, m.fit(segs, w, true, stRev))
			continue
		case r.sel:
			for j := range segs {
				segs[j].style = stPillSelect + segs[j].style
			}
		}
		if framed {
			segs = append(append([]seg{{"│", line}}, segs...), seg{"│", line})
		}
		out = append(out, draw(segs))
	}
	if framed {
		out = append(out, draw([]seg{{"╰" + strings.Repeat("─", inner) + "╯", line}}))
	}
	return out[:min(len(out), h)]
}

// liveGauge is one value of the top rows. prio 0 is shown in every window;
// higher numbers go first when it is narrow.
type liveGauge struct {
	summaryTile
	prio int
}

// liveGauges draws the state and the use of the VM in two rows. What the VM
// got is in the label, what it uses is the value.
func (m *dashModel) liveGauges(w int) []string {
	r := m.live.st.rec
	var gs []liveGauge
	add := func(prio int, value, style, label string) {
		gs = append(gs, liveGauge{summaryTile{value: value, valueStyle: style, label: label}, prio})
	}
	vm := r.VM
	if vm == nil {
		vm = &helperipc.WatchVM{}
	}
	state, over := vm.State, m.live.st.phase == liveOver
	if over {
		state = helperipc.StateStopped
	}
	add(0, app.Shown(app.Dash(state)), liveStateStyle(state), "State")
	health := vm.Health
	if over {
		health = ""
	}
	add(3, app.Shown(app.Dash(health)), app.HealthStyle(helperipc.VMInfo{Health: health}), "Health")
	up := "-"
	if !vm.Started.IsZero() && !over {
		up = app.FormatUptime(max(m.now.Unix()-vm.Started.Unix(), 0))
	}
	add(7, up, "", "Uptime")

	var a helperipc.WatchAllocated
	var u *helperipc.WatchUsed
	if r.Resources != nil {
		a = r.Resources.Allocated
		if !over {
			u = r.Resources.Used
		}
	}
	percent := func(pct int, known bool) (string, string) {
		if !known {
			return "-", term.AnsiDim
		}
		return fmt.Sprintf("%s %3d%%", app.UsageBar(pct), pct), app.UsageStyle(pct)
	}
	share := func(used, total int64) (string, string) {
		if total <= 0 {
			return percent(0, false)
		}
		return percent(int(used*100/total), true)
	}
	cpu, style := percent(0, false)
	if u != nil && u.CPUPercent != nil {
		cpu, style = percent(*u.CPUPercent, true)
	}
	add(1, cpu, style, fmt.Sprintf("CPU of %d vCPU%s", a.VCPUs, map[bool]string{true: "s"}[a.VCPUs != 1]))
	if u == nil {
		u = &helperipc.WatchUsed{}
	}
	mem, style := share(u.MemoryMiB, u.MemoryTotalMiB)
	add(2, mem, style, "Memory of "+term.FormatMiB(int64(a.MemoryMiB)))
	if a.ScratchMiB > 0 {
		v, style := share(u.ScratchMiB, u.ScratchTotalMiB)
		add(5, v, style, "Scratch of "+term.FormatMiB(int64(a.ScratchMiB)))
	}
	if a.VaultMiB > 0 {
		v, style := share(u.VaultMiB, u.VaultTotalMiB)
		add(6, v, style, "Vault of "+term.FormatMiB(int64(a.VaultMiB)))
	}
	if b := r.Budget; b != nil && b.Limited {
		v, style := liveBudgetUse(b)
		add(4, v, style, "Data Budget")
	}
	network, style := "Open", term.AnsiGreen
	switch {
	case r.Controls == nil || over:
		network, style = "-", term.AnsiDim
	case len(r.Controls.NetworkBlocks) > 0:
		network, style = "Blocked", term.AnsiYellow
	}
	add(0, network, style, "Network")

	// Each column is as wide as the widest label of this VM, at least.
	need := 0
	for _, g := range gs {
		need = max(need, textCells(g.label), textCells(g.value))
	}
	for len(gs) > 2 && len(gs)*(need+2)-1 > w {
		at := 0
		for i, g := range gs {
			if g.prio > gs[at].prio {
				at = i
			}
		}
		gs = append(gs[:at], gs[at+1:]...)
	}
	tiles := make([]summaryTile, len(gs))
	for i, g := range gs {
		tiles[i] = g.summaryTile
	}
	return m.tileRows(tiles, w, max((w+1)/len(tiles)-2, 1))
}

func liveStateStyle(state string) string {
	switch state {
	case helperipc.StateStopping, helperipc.StateUnavailable:
		return term.AnsiYellow
	case "":
		return term.AnsiDim
	}
	return app.StateStyle(helperipc.VMInfo{State: state})
}

// liveBudgetUse is the fullest counter of the data budget.
func liveBudgetUse(b *helperipc.WatchBudget) (string, string) {
	if b.State == "unknown" {
		return "Unknown", term.AnsiYellow // never the same as nothing used
	}
	pct := 0
	for _, c := range b.Counters {
		if c.UsedBytes != nil && c.LimitBytes > 0 {
			pct = max(pct, int(min(*c.UsedBytes, c.LimitBytes)*100/c.LimitBytes))
		}
	}
	if b.State == "spent" {
		return "Spent", term.AnsiRed
	}
	return fmt.Sprintf("%s %3d%%", app.UsageBar(pct), pct), app.UsageStyle(pct)
}

// liveBudgetRows are the counters of the data budget, at most n of them.
func (m *dashModel) liveBudgetRows(n int) []boxRow {
	b := m.live.st.rec.Budget
	if b == nil || !b.Limited {
		return nil
	}
	var out []boxRow
	add := func(segs ...seg) { out = append(out, boxRow{segs: segs}) }
	for i, c := range b.Counters {
		if i == n {
			add(seg{fmt.Sprintf(" +%d more", len(b.Counters)-n+b.More), term.AnsiDim})
			break
		}
		use, style := "Unknown", term.AnsiYellow
		if c.UsedBytes != nil {
			pct := int(min(*c.UsedBytes, c.LimitBytes) * 100 / max(c.LimitBytes, 1))
			use, style = fmt.Sprintf("%s %3d%%", app.UsageBar(pct), pct), app.UsageStyle(pct)
			use += "  " + term.HumanBytes(*c.UsedBytes)
		}
		row := []seg{{fmt.Sprintf(" %-9s ", app.Shown(c.Direction)), term.AnsiDim}, {use, style}, {" of " + term.HumanBytes(c.LimitBytes), ""}}
		if b.PerDestination {
			_, site, _ := strings.Cut(c.Scope, ":")
			row = append(row, seg{"  " + term.Clean(site), term.AnsiDim})
		}
		add(row...)
	}
	if len(b.Counters) == 0 {
		add(seg{" None used yet", term.AnsiDim})
	}
	add(seg{fmt.Sprintf(" %-9s ", "Resets"), term.AnsiDim}, seg{b.ResetText(), term.AnsiDim})
	return out
}

// liveNotice is the row under the gauges: how the connection stands, the most
// important fact about the VM, and when the last record came.
func (m *dashModel) liveNotice(w int) string {
	l := &m.live
	name := term.Clean(l.name)
	mark, style := "● Live", term.AnsiGreen
	text, textStyle := "", ""
	warn := func(s string) { text, textStyle = s, term.AnsiYellow }
	r := l.st.rec
	switch {
	case l.st.phase == liveOpening:
		mark, style = m.mark()+"Connecting", term.AnsiCyan
	case l.st.phase == liveLost:
		mark, style = "○ Not Connected", term.AnsiYellow
		warn(m.mark() + "Connecting again to the Scuro service")
		if r.VM != nil {
			warn(m.mark() + "Connecting again to the Scuro service. The values are not current")
		}
	case l.st.phase == liveOver:
		mark, style = "○ Ended", term.AnsiDim
		text = name + " stopped"
		if r.End != nil && r.End.Reason == helperipc.WatchReplaced || r.End == nil {
			text = name + " stopped or restarted"
		}
		if m.liveNewBoot() {
			warn(name + " started again. Press Enter to watch the new start")
		}
	case r.VM != nil && r.VM.State == helperipc.StateUnavailable:
		warn("The state is not known: " + term.Clean(r.VM.Reason))
	case r.VM != nil && r.VM.State == helperipc.StateStopping:
		warn("Stopping " + name)
	case r.Controls != nil && len(r.Controls.NetworkBlocks) > 0:
		warn("Network blocked: " + app.NetworkBlockText(r.Controls.NetworkBlocks))
		if len(r.Controls.NetworkBlocks) == 1 && r.Controls.NetworkBlocks[0] == helperipc.NetworkBlockVM {
			warn("Network blocked until it is restored or this VM stops")
		}
	case r.Budget != nil && r.Budget.State == "spent":
		warn("The data budget is spent. It resets at: " + r.Budget.ResetText())
	case r.Budget != nil && r.Budget.State == "unknown":
		warn("The Scuro service restarted. Limited traffic is blocked until: " + r.Budget.ResetText())
	case r.Resources != nil && r.Resources.Used == nil:
		switch r.Resources.Reason {
		case helperipc.WatchNoReply:
			warn("The guest does not answer. Its resource use is not known")
		case helperipc.WatchNoAgent:
			text, textStyle = "This machine has no guest agent. Its resource use is not known", term.AnsiDim
		}
	}
	left := []seg{{" " + mark, style}}
	if text != "" {
		left = append(left, seg{"  " + text, textStyle})
	}
	var right []seg
	rows, _ := m.liveRows()
	if counts := netCounts(rows); counts != "" && m.liveLayout == liveFocusLog {
		right = append(right, seg{counts, term.AnsiDim})
	}
	if !l.st.at.IsZero() && w >= liveWide {
		if len(right) > 0 {
			right = append(right, seg{" · ", term.AnsiDim})
		}
		right = append(right, seg{"Updated " + m.set.clock(l.st.at), term.AnsiDim})
	}
	return m.padBetween(left, right, w)
}

// liveLogBox draws the console log in a box of w columns and h rows.
func (m *dashModel) liveLogBox(w, h int) []string {
	l := &m.live
	var rows []boxRow
	note := ""
	text := strings.TrimRight(l.log, "\n")
	room := max(h-m.boxEdge(w), 1)
	switch {
	case l.logErr != "" && !l.logRead:
		for _, t := range wrapText(l.logErr, w-4) {
			rows = append(rows, boxRow{segs: []seg{{" " + t, term.AnsiYellow}}})
		}
	case !l.logRead:
		rows = append(rows, boxRow{segs: []seg{{" " + m.loading(), ""}}})
	case text == "":
		rows = append(rows, boxRow{segs: []seg{{" No output yet", term.AnsiDim}}})
	default:
		all := strings.Split(text, "\n")
		off := min(l.logOff, max(len(all)-room, 0))
		if l.logAll {
			l.logOff = off // no line is left to scroll to
		}
		end := len(all) - off
		for _, t := range all[max(end-room, 0):end] {
			rows = append(rows, boxRow{segs: []seg{{" " + t, ""}}})
		}
		if l.logOff > 0 {
			note = fmt.Sprintf("%d %s Back", off, term.Plural(off, "Line", "Lines"))
		}
	}
	return m.box("CONSOLE LOG", note, rows, w, h)
}

// liveNetBoxes draws the network list in h rows of w columns: the requests
// that were blocked, and under them what was allowed or failed. Without room
// for two boxes both are in one. top and left are where the first row is on
// the screen.
func (m *dashModel) liveNetBoxes(w, h, top, left int) []string {
	rows, more := m.liveRows()
	split := 0
	for split < len(rows) && rows[split].result == resultBlocked {
		split++
	}
	edge := m.boxEdge(w)
	if h < 2*edge+8 {
		return m.liveNetBox("NETWORK", rows, more, true, w, h, top, left)
	}
	room := h - 2*edge
	want, rest := max(split, 1), max(len(rows)-split, 1)
	a := min(want, max(room/2, room-rest))
	if want+rest < room {
		a = room / 2 // both fit, so the boxes stay where they are
		a = min(max(a, want), room-rest)
	}
	out := m.liveNetBox("BLOCKED REQUESTS", rows[:split], more, false, w, a+edge, top, left)
	return append(out, m.liveNetBox("RECENT ACTIVITY", rows[split:], 0, true, w, h-len(out), top+len(out), left)...)
}

// liveNetBox draws one part of the list.
func (m *dashModel) liveNetBox(title string, rows []netRow, more int, results bool, w, h, top, left int) []string {
	room := max(h-m.boxEdge(w), 1)
	inner := w - m.boxEdge(w) + 1
	start := 0
	if sel := m.liveSelected(rows); sel >= room {
		start = sel - room + 1
	}
	end := min(start+room, len(rows))
	var notes []string
	if more > 0 {
		notes = append(notes, fmt.Sprintf("%d New", more))
	}
	if end-start < len(rows) {
		notes = append(notes, fmt.Sprintf("%d to %d of %d", start+1, end, len(rows)))
	}
	// Time, count and result have fixed places. The destination and, when
	// there is room, the reason share the rest.
	counts := 0
	for _, r := range rows[start:end] {
		if r.count > 1 {
			counts = max(counts, len(strconv.FormatUint(r.count, 10))+1)
		}
	}
	free := inner - 1 - 10 - 1
	if counts > 0 {
		free -= counts + 2
	}
	if results {
		free -= 9
	}
	reason := 0
	if free >= 50 {
		reason = free / 2
		free -= reason + 2
	}
	cell := func(s string, n int, mid bool) string {
		r := clipRunes([]rune(term.Clean(s)), n, mid)
		return string(r) + strings.Repeat(" ", max(n-runesCells(r), 0))
	}
	var out []boxRow
	for i, r := range rows[start:end] {
		key := r.key()
		b := boxRow{key: key, sel: key == m.live.sel}
		gutter := seg{" ", ""}
		if b.sel {
			gutter = seg{m.selMarker(), term.AnsiBold + term.AnsiBrightBlue}
		}
		b.segs = []seg{gutter, {cell(m.set.clock(time.Unix(r.at, 0)), 8, false) + "  ", term.AnsiDim}}
		if results {
			b.segs = append(b.segs, seg{cell(r.result, 7, false) + "  ", netResultStyle(r.result)})
		}
		b.segs = append(b.segs, seg{cell(r.dest, max(free, 1), true), ""})
		if reason > 0 {
			b.segs = append(b.segs, seg{"  " + cell(r.reason, reason, false), term.AnsiDim})
		}
		if counts > 0 {
			n := ""
			if r.count > 1 {
				n = "×" + strconv.FormatUint(r.count, 10)
			}
			b.segs = append(b.segs, seg{"  " + strings.Repeat(" ", max(counts-textCells(n), 0)) + n, term.AnsiDim})
		}
		out = append(out, b)
		m.live.hits = append(m.live.hits, liveHit{row: top + 1 + i, from: left, to: left + w, key: key})
	}
	if len(rows) == 0 {
		text := "Nothing yet"
		switch {
		case m.live.st.rec.Network == nil:
			text = m.loading()
		case !results:
			text = "No request was blocked"
		}
		out = append(out, boxRow{segs: []seg{{" " + text, term.AnsiDim}}})
	}
	return m.box(title, strings.Join(notes, " · "), out, w, h)
}

// liveNetTable draws the list with every column, and under it what the
// selected row means, the notes of the router and the data budget.
func (m *dashModel) liveNetTable(w, h, top int) []string {
	rows, more := m.liveRows()
	line := func(s, style string) string { return m.fit(ellipsis([]seg{{" " + s, style}}, w), w, false, "") }
	var foot []string
	sel := m.liveSelected(rows)
	if sel >= 0 && rows[sel].what != "" {
		for _, t := range wrapText(rows[sel].what, max(w-2, 20)) {
			foot = append(foot, line(t, term.AnsiDim))
		}
	}
	if n := m.live.st.rec.Network; n != nil {
		for _, t := range activityNotes(&n.NetActivity) {
			foot = append(foot, line(t, term.AnsiYellow))
		}
	}
	if b := m.liveBudgetRows(4); len(b) > 0 && h >= len(b)+len(foot)+10 {
		foot = append(foot, "")
		foot = append(foot, m.box("DATA BUDGET", "", b, w, len(b)+m.boxEdge(w))...)
	}
	if h-len(foot)-1 < 5 {
		foot = nil
	}
	if more > 0 {
		foot = append([]string{line(fmt.Sprintf("%d new %s since the selection", more, term.Plural(more, "row", "rows")), term.AnsiCyan)}, foot...)
	}
	var out []string
	if len(rows) == 0 {
		text := "No network activity yet"
		if m.live.st.rec.Network == nil {
			text = m.loading()
		}
		out = []string{line(text, term.AnsiDim)}
	} else {
		var cells [][]tcell
		for _, r := range rows {
			cells = append(cells, []tcell{{m.set.clock(time.Unix(r.at, 0)), term.AnsiDim}, {r.dest, term.AnsiBold},
				{r.result, netResultStyle(r.result)}, {strconv.FormatUint(r.count, 10), term.AnsiDim}, {r.reason, ""}})
		}
		room := h
		if len(foot) > 0 {
			room -= len(foot) + 1
		}
		out = m.table([]tcol{{head: "LAST SEEN", drop: 1}, {head: "DESTINATION", mid: true}, {head: "RESULT"},
			{head: "COUNT", drop: 3}, {head: "REASON", drop: 2, last: true}}, cells, sel, w, room)
		first, body := tableWindow(len(rows), sel, room)
		for i := first; i < min(first+body, len(rows)); i++ {
			m.live.hits = append(m.live.hits, liveHit{row: top + 2 + i - first, from: 0, to: w, key: rows[i].key()})
		}
	}
	if len(foot) > 0 {
		for len(out) < h-len(foot) {
			out = append(out, "")
		}
		out = append(out, foot...)
	}
	return out
}
