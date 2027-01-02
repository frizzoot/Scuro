package dashboard

import (
	"cmp"
	"fmt"
	"strings"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
	"scuro/internal/textsafe"
)

// A piece of a line with one style.
type seg struct{ s, style string }

const (
	stRev = "\033[7m"
	// statusLines is the most lines a status message takes above the key
	// line. Five hold the change to a route between two VMs with the
	// longest names (63 characters) at 80 columns.
	statusLines = 5
)

// selMarker is the 1-cell selection indicator placed in the existing left
// gutter so moving selection never shifts column positions.
func (m *dashModel) selMarker() string {
	if m.fine {
		return "▎"
	}
	return ">"
}

// fitSurface draws segments on a derived theme surface when a bundled theme is
// active, preserving each segment's semantic foreground colors against the
// surface background and restoring the canvas at the row boundary.
func (m *dashModel) fitSurface(segs []seg, w int, pad bool, surf surfaceRole) string {
	ts := m.activeTheme()
	if ts == nil {
		whole := ""
		if surf == surfSelect {
			whole = stRev
		}
		return m.fitRaw(segs, w, pad, whole)
	}
	st := ts.s[surf]
	canvas := ts.s[surfCanvas]
	var b strings.Builder
	b.WriteString(st.base)
	n := 0
	for _, sg := range segs {
		if n >= w {
			break
		}
		// Everything on screen passes here, so untrusted text (names, errors)
		// can never carry a control sequence or a line break to the terminal.
		t := headCells([]rune(textsafe.Line(sg.s)), w-n)
		n += runesCells(t)
		pillSurf, rawStyle, isPill := stripPillToken(sg.style)
		style := theme.Replace(rawStyle)
		if isPill {
			ps := ts.s[pillSurf]
			b.WriteString(ps.base)
			if style != "" {
				b.WriteString(ps.rep.Replace(style))
			}
			b.WriteString(string(t))
			b.WriteString(term.AnsiOff)
			b.WriteString(st.base)
		} else if style != "" {
			b.WriteString(st.rep.Replace(style))
			b.WriteString(string(t))
			b.WriteString(term.AnsiOff)
			b.WriteString(st.base)
		} else {
			b.WriteString(string(t))
		}
	}
	if pad && n < w {
		b.WriteString(strings.Repeat(" ", w-n))
	}
	b.WriteString(term.AnsiOff)
	b.WriteString(canvas.base)
	return b.String()
}

// fit draws segments in at most w columns, padding to w with spaces when pad.
func (m *dashModel) fit(segs []seg, w int, pad bool, whole string) string {
	if whole == stRev && m.themeOn() {
		return m.fitSurface(segs, w, pad, surfSelect)
	}
	return m.fitRaw(segs, w, pad, whole)
}

func (m *dashModel) fitRaw(segs []seg, w int, pad bool, whole string) string {
	var b strings.Builder
	n := 0
	for _, sg := range segs {
		if n >= w {
			break
		}
		// Everything on screen passes here, so untrusted text (names, errors)
		// can never carry a control sequence or a line break to the terminal.
		t := headCells([]rune(textsafe.Line(sg.s)), w-n)
		n += runesCells(t)
		_, style, _ := stripPillToken(sg.style)
		if whole != "" {
			style = whole
		}
		style = theme.Replace(style)
		if style != "" && (m.color || style == stRev) {
			b.WriteString(style + string(t) + term.AnsiOff)
		} else {
			b.WriteString(string(t))
		}
	}
	if pad && n < w {
		sp := strings.Repeat(" ", w-n)
		if whole != "" && (m.color || whole == stRev) {
			sp = whole + sp + term.AnsiOff
		}
		b.WriteString(sp)
	}
	return b.String()
}

// theme turns the standard green, yellow, red and magenta into their lighter
// variants on screen, so the states and warnings stand out from the labels,
// which stay in the darker dim and standard colours. The command line keeps
// the standard ones.
var theme = strings.NewReplacer("\033[32m", "\033[92m", "\033[33m", "\033[93m", "\033[31m", "\033[91m", "\033[35m", "\033[95m")

func plain(s string) []seg { return []seg{{s: s}} }

// mark is the activity mark for something in progress, followed by a space,
// or "" when the indicator is off (Settings). Drawing it tells the loop to
// keep the screen moving.
func (m *dashModel) mark() string {
	if !m.set.activityOn() {
		return ""
	}
	m.spinShown = true
	return app.SpinFrames[(m.spin+1)%len(app.SpinFrames)] + " " // the first frame is "/"
}

// loading is the text shown where a list has not arrived yet.
func (m *dashModel) loading() string { return m.mark() + "Loading..." }

// busyText is the bottom line while an action runs: the mark, what is being
// done and, once it is worth reading, for how long.
func (m *dashModel) busyText() string {
	s := m.mark() + term.Sentence(m.busy) + "..."
	if d := m.now.Sub(m.busyAt); !m.busyAt.IsZero() && d >= app.SpinElapsedAfter {
		s += "  " + term.ShortDuration(d)
	}
	return s
}

// questionLines uses the rows between the header and key line. The same
// check controls whether the user can answer the question.
func (m *dashModel) questionLines() ([]string, bool) {
	if m.w < 20 || m.h < 6 {
		return nil, false
	}
	width := m.w - 2
	var lines []string
	for _, text := range wrapText(term.Clean(term.Sentence(m.prompt)), width) {
		// A VM name or path may be wider than the terminal on its own.
		line := []rune(text)
		for len(line) > width {
			lines = append(lines, string(line[:width]))
			line = line[width:]
		}
		lines = append(lines, string(line))
	}
	return lines, len(lines) > 0 && len(lines) <= m.h-4
}

// render returns the whole screen as a string of exactly m.h lines.
func (m *dashModel) render() string {
	w, h := max(m.w, 20), max(m.h, 6)
	m.spinShown = false
	lines := make([]string, 0, h)
	add := func(s string) { lines = append(lines, s) }

	for _, l := range m.headerLines(w) {
		add(l)
	}
	body := h - len(lines) - 2 // below the header: status line and key line
	m.dialogBox = dialogBounds{}
	view := m.mode
	if view == modeConfirm {
		view = m.confirmBack // keep showing the screen the question is about
	}
	if view == modeText {
		view = m.text.back
	}
	floatMenu := m.mode == modeMenu && m.menu.tone != dialogNone && m.menu.back != modeInput && m.menu.back != modeMenu
	if floatMenu {
		view = m.menu.back
	}
	switch view {
	case modeHelp:
		for _, l := range m.helpScreen(w, body) {
			add(l)
		}
	case modeMessages:
		for _, l := range m.messagesScreen(w, body) {
			add(l)
		}
	case modeSettings:
		for _, l := range m.settingsScreen(w, body) {
			add(l)
		}
	case modeLogs:
		// The header names the VM and the section; the log gets the room.
		all := strings.Split(strings.TrimRight(term.Clean(m.logs), "\n"), "\n")
		if m.logs == "" {
			all = []string{"No output yet"}
		}
		room := body
		if m.logOff > 0 && len(all) > room {
			all = all[:max(len(all)-m.logOff, room)]
		}
		if len(all) > room {
			all = all[len(all)-room:]
		}
		for _, l := range all {
			add(m.fit(plain(" "+l), w, false, ""))
		}
	case modeSecret:
		for _, l := range m.secretPage(w, body) {
			add(l)
		}
	case modeSecrets:
		for _, l := range m.secretsScreen(w, body) {
			add(l)
		}
	case modeInput:
		for _, l := range m.secretInputPage(w) {
			add(l)
		}
	case modePolicies:
		for _, l := range m.policiesScreen(w, body) {
			add(l)
		}
	case modePolicy:
		for _, l := range m.policyPage(w, body) {
			add(l)
		}
	case modeNet:
		for _, l := range m.netScreen(w, body) {
			add(l)
		}
	case modeMenu:
		for _, l := range m.menuScreen(w, body) {
			add(l)
		}
	case modeLaunch:
		for _, l := range m.newVMScreen(w, body) {
			add(l)
		}
	case modeFwdPick:
		for _, l := range m.fwdPickScreen(w, body) {
			add(l)
		}
	case modeStorage, modeTypeConfirm:
		for _, l := range m.storageScreen(w, body) {
			add(l)
		}
	case modeVault:
		for _, l := range m.vaultScreen(w, body) {
			add(l)
		}
	case modeInfo:
		for _, l := range m.infoLines(w, body) {
			add(l)
		}
	case modeHost:
		for _, l := range m.hostScreen(w, body) {
			add(l)
		}
	case modeInventory:
		for _, l := range m.inventoryScreen(w, body) {
			add(l)
		}
	case modeView:
		for _, l := range m.viewScreen(w, body) {
			add(l)
		}
	default:
		// Under the list: the selected VM's summary, then the forwards. Each
		// block is left out when it would squeeze the list below a few rows.
		var panel []string
		for _, blk := range [][]string{m.detailLines(w)} {
			if len(blk) > 0 && len(panel)+len(blk)+2 <= h-2-6 {
				panel = append(append(panel, ""), blk...)
			}
		}
		if len(panel) > 0 {
			panel = append(panel, "")
		}
		for _, l := range m.listLines(w, body-len(panel)) {
			add(l)
		}
		for len(lines) < h-2-len(panel) {
			add("")
		}
		lines = lines[:h-2-len(panel)]
		lines = append(lines, panel...)
	}
	for len(lines) < h-2 {
		add("")
	}
	lines = lines[:h-2]
	m.overlayStart = 0
	if floatMenu {
		if !m.buildFloatingMenu(lines, w, body) {
			// Fall back to full-width scrollable menu when the terminal is too small.
			lines = lines[:3]
			for _, l := range m.menuScreen(w, body) {
				lines = append(lines, l)
			}
			for len(lines) < h-2 {
				lines = append(lines, "")
			}
			lines = lines[:h-2]
		}
	}
	markOverlay := func(top int) {
		if top < 3 {
			top = 3
		}
		if top-1 >= 3 {
			lines[top-1] = m.fit([]seg{{strings.Repeat("─", max(w, 1)), term.AnsiDim}}, w, false, "")
			top--
		}
		if m.overlayStart == 0 || top < m.overlayStart {
			m.overlayStart = top
		}
	}
	if m.mode == modeTypeConfirm {
		// The question and the name to type go just above the line where the
		// name is typed, in as many lines as they need, so they are always
		// read in full. When they do not fit, nothing is drawn and nothing can
		// be confirmed (see typeLines).
		if q, fits := m.typeLines(w); fits {
			top := len(lines) - len(q)
			for i, l := range q {
				style := term.AnsiBold + term.AnsiRed
				if i >= len(q)-1 || strings.HasPrefix(l, "Name: ") {
					style = term.AnsiBold + term.AnsiBrightWhite
				}
				if at := top + i; at >= 3 {
					lines[at] = m.fit([]seg{{" " + l, style}}, w, false, "")
				}
			}
			markOverlay(top)
		}
	}
	var question, questionStyle string
	confirmFloated := false
	if m.mode == modeConfirm {
		questionStyle = term.AnsiBold + term.AnsiYellow
		if m.promptDanger {
			questionStyle = term.AnsiBold + term.AnsiRed
		}
		if m.buildFloatingConfirm(lines, w, body) {
			confirmFloated = true
		} else {
			question = "Resize to confirm"
			if wrapped, fits := m.questionLines(); fits {
				question = wrapped[len(wrapped)-1]
				above := len(wrapped) - 1
				if above > 0 {
					top := len(lines) - above
					for i, l := range wrapped[:above] {
						at := top + i
						lines[at] = m.fit([]seg{{" " + l, questionStyle}}, w, false, "")
					}
					markOverlay(top)
				}
			}
		}
	}
	m.expireStatus()
	// The cursor shows only where text is typed (see caretPos).
	field := func(text string, col int, style string) {
		if col >= 0 && col < w {
			m.caret = caretPos{row: len(lines), col: col, on: m.nativeCursor}
		}
		add(m.fit([]seg{{" " + text, style}}, w, false, ""))
	}
	m.caret = caretPos{}
	if m.terminalTyping() {
		m.caret = m.terminal.caret
	}
	switch {
	case m.mode == modeText:
		text, col := m.textPrompt(w)
		field(text, col, term.AnsiBold+term.AnsiBrightCyan)
	case m.mode == modeInput:
		text, col := m.inputField()
		field(text, col, term.AnsiBold+term.AnsiBrightCyan)
	case m.mode == modeTypeConfirm:
		text, col := m.typePrompt(w)
		field(text, col, term.AnsiBold+term.AnsiRed)
	case m.mode == modeConfirm:
		if confirmFloated {
			add("")
		} else {
			add(m.fit([]seg{{" " + question, questionStyle}}, w, false, ""))
		}
	case m.busy != "" && !(m.status != "" && m.statusE):
		// An action is running: say so for as long as it does, whatever the
		// message time. Only an error may take the line meanwhile.
		add(m.fit([]seg{{" " + m.busyText(), term.AnsiCyan}}, w, false, ""))
	case m.status != "":
		style := m.statusStyle()
		if m.dialogBox.active || (m.mode == modeMenu && m.menu.tone != dialogNone) {
			// Never let a multi-line status notification overwrite an active
			// dialog; keep it confined to the single status row.
			add(m.fit([]seg{{" " + m.status, style}}, w, false, ""))
			break
		}
		// A long message takes the lines above the bottom line too (at most
		// statusLines in all), so a change it names is read in full, even
		// between two VMs with the longest names.
		parts := wrapText(m.status, max(w-2, 10))
		if len(parts) == 0 {
			parts = []string{""}
		}
		if len(parts) > statusLines {
			parts = append(parts[:statusLines-1], strings.Join(parts[statusLines-1:], " "))
		}
		if above := len(parts) - 1; above > 0 {
			top := len(lines) - above
			for i, l := range parts[:above] {
				if at := top + i; at >= 3 {
					lines[at] = m.fit([]seg{{" " + l, style}}, w, false, "")
				}
			}
			markOverlay(top)
		}
		add(m.fit([]seg{{" " + parts[len(parts)-1], style}}, w, false, ""))
	default:
		add("")
	}
	add(m.footerLine(w))
	return strings.Join(lines, "\n")
}

// detailLines sum up the selected VM under the list: a heading with its name,
// the security checks, then memory, disk and ids. `i` has the full story. Pairs
// that do not fit the window are left out, never cut in half.
func (m *dashModel) detailLines(w int) []string {
	v, ok := m.selected()
	if !ok || m.mode != modeList {
		return nil
	}
	name := term.Clean(v.Name)
	if app.State(v) == helperipc.StateStopped {
		return []string{m.titleLine(name, "", w)}
	}
	good := func(ok bool) string {
		if ok {
			return term.AnsiGreen
		}
		return term.AnsiYellow
	}
	type pair struct{ label, value, style string }
	// A labelled row: a dim group name in a fixed gutter, then label/value
	// pairs. Pairs that do not fit the window are left out, never cut in half.
	row := func(group string, ps []pair) string {
		segs := []seg{{fmt.Sprintf(" %-9s ", group), term.AnsiBrightBlue}}
		n := 11
		for i, p := range ps {
			size := textCells(p.label) + 1 + textCells(term.Clean(p.value))
			if i > 0 {
				size += 3
			}
			if n+size > w {
				break
			}
			n += size
			if i > 0 {
				segs = append(segs, seg{"   ", ""})
			}
			segs = append(segs, seg{p.label + " ", term.AnsiDim}, seg{term.Clean(p.value), p.style})
		}
		if m.themeOn() {
			return m.fitSurface(segs, w, true, surfChrome)
		}
		return m.fit(segs, w, false, "")
	}
	checks := []pair{
		{"Channel", app.Shown(app.Dash(v.Channel)), good(v.Channel == "secure")},
		{"Scratch", app.Shown(app.Dash(v.Scratch)), good(v.Scratch != helperipc.ScratchPlain)},
		{"TPM", app.Shown(app.Dash(v.TPM)), good(v.TPM == helperipc.TPMMeasured)},
		{"E2E", app.Shown(app.E2E(v)), good(v.EndToEnd == helperipc.EndToEndOn)},
	}
	if len(v.NetworkBlocks) > 0 {
		checks = append(checks, pair{"Network", "Blocked", term.AnsiYellow})
	}
	if v.Inspect != "" {
		checks = append(checks, pair{"Inspect", v.Inspect, good(v.Inspect != helperipc.InspectOff)})
	}
	ids := []pair{{"CID", fmt.Sprint(v.CID), ""}, {"PID", fmt.Sprint(v.PID), ""}}
	if v.Owner != "" {
		ids = append(ids, pair{"Owner", v.Owner, ""})
	}
	lines := []string{m.titleLine(name, "", w), row("Security", checks), row("Host", ids)}
	if p, ok := m.vmHostUse(v); ok {
		// What the VM was given and what its process really takes on the host.
		var use []pair
		if p.VCPUs > 0 {
			use = append(use, pair{"vCPUs", fmt.Sprint(p.VCPUs), ""})
		}
		if p.MemMiB > 0 {
			use = append(use, pair{"Memory", term.FormatMiB(int64(p.MemMiB)), ""})
		}
		use = append(use, pair{"Resident", term.FormatMiB(int64(p.RSSKiB >> 10)), ""}, pair{"CPU", procCPU(p), ""})
		lines = append(lines, row("Resources", use))
	}
	return lines
}

func (m *dashModel) listLines(w, body int) []string {
	if m.listErr != "" {
		// A failed read must never look like an empty host.
		out := []string{m.fit([]seg{{" VM count unknown. The VM list cannot be read", term.AnsiRed}}, w, false, "")}
		for _, l := range wrapText(m.listErr, w-2) {
			out = append(out, m.fit([]seg{{" " + l, term.AnsiRed}}, w, false, ""))
		}
		for _, l := range wrapText("Retrying. Host › Doctor checks this machine and the Scuro services.", w-2) {
			out = append(out, m.fit([]seg{{" " + l, term.AnsiDim}}, w, false, ""))
		}
		return out
	}
	if !m.loaded {
		return []string{m.fit(plain(" "+m.loading()), w, false, "")}
	}
	if len(m.vms) == 0 {
		// The Running section reads only running VMs, so it cannot say
		// whether saved VMs exist: it points to the sections that show them.
		hint := "No active VMs. Press → to show saved VMs that are stopped."
		switch {
		case m.filter != "":
			hint = "No VMs match the filter. Esc clears it."
		case len(m.allVMs) == 0 && m.listSec == listAll:
			hint = "No VMs yet."
		case len(m.allVMs) == 0 && m.listSec == listRunning && !m.readOnly:
			hint = "No active VMs. Press → to show saved VMs that are stopped, or n to create a VM. For a plain Debian machine, choose the debian image."
		case m.listSec == listStopped:
			hint = "No saved VMs that are stopped."
		}
		var out []string
		for _, l := range wrapText(hint, w-2) {
			out = append(out, m.fit([]seg{{" " + l, term.AnsiDim}}, w, false, ""))
		}
		return out
	}
	fcount := map[string]int{}
	for _, f := range m.fwds {
		fcount[f.Name]++
	}
	nw, iw, sw := len("VM"), len("IMAGE"), len("SECURITY")
	lw := nw // the widest label
	owners, anyGPU := map[string]bool{}, false
	labels := map[string]int{}
	for _, v := range m.vms {
		labels[v.Label]++
		lw = max(lw, textCells(term.Clean(cmp.Or(v.Label, v.Name))))
		nw = max(nw, textCells(app.LabelAndHost(v.Label, v.Name)))
		iw = max(iw, textCells(term.Clean(app.Dash(v.Image))))
		sw = max(sw, textCells(app.SecurityCell(v)))
		owners[v.Owner] = true
		anyGPU = anyGPU || len(v.GPUs) > 0
	}
	nw, iw, sw = min(nw, 32), min(iw, 32), min(sw, 40)
	cell := func(s string, n int) string {
		r := clipRunes([]rune(term.Clean(s)), n, false)
		return string(r) + strings.Repeat(" ", n-len(r))
	}
	// Names and images are cut in the middle: their ends tell VMs apart.
	midCell := func(s string, n int) string {
		r := clipRunes([]rune(term.Clean(s)), n, true)
		return string(r) + strings.Repeat(" ", n-len(r))
	}
	// Numbers line up on the right, text on the left.
	rcell := func(s string, n int) string {
		r := []rune(term.Clean(s))
		if len(r) > n {
			r = r[:n]
		}
		return strings.Repeat(" ", n-len(r)) + string(r)
	}

	// Columns, in screen order. The window decides which are shown and how
	// wide: when it is too narrow, the least important go first (FWD, OWNER,
	// GPU, HEALTH, UP, IMAGE); extra width goes first to the labels and the
	// image name, then to longer usage bars, then to spelling out the security
	// checks, then to the storage columns, and last to label and hostname.
	type column struct {
		head string
		w    int
		drop int // 0: never dropped; else the order of dropping, 1 first
	}
	cols := []column{{"VM", min(nw, 12), 0}, {"STATE", 7, 0}, {"HEALTH", 8, 4}, {"UP", 6, 5},
		{"CPU", app.BarWidth + 5, 0}, {"MEM", app.BarWidth + 5, 0}, {"SECURITY", len("No alerts"), 0}, {"IMAGE", min(iw, 12), 6}}
	if len(owners) > 1 {
		cols = append(cols, column{"OWNER", 8, 2})
	}
	cols = append(cols, column{"FWD", 4, 1})
	if anyGPU {
		cols = append(cols, column{"GPU", 12, 3})
	}
	width := func() int {
		n := 1 + 2*(len(cols)-1)
		for _, c := range cols {
			n += c.w
		}
		return n
	}
	for width() > w {
		at := -1
		for i, c := range cols {
			if c.drop > 0 && (at < 0 || c.drop < cols[at].drop) {
				at = i
			}
		}
		if at < 0 {
			break
		}
		cols = append(cols[:at], cols[at+1:]...)
	}
	col := func(head string) *column {
		for i := range cols {
			if cols[i].head == head {
				return &cols[i]
			}
		}
		return nil
	}
	grow := func(c *column, to int) {
		if c != nil {
			c.w += max(0, min(to-c.w, w-width()))
		}
	}
	grow(col("VM"), min(lw, 20))
	grow(col("IMAGE"), iw)
	grow(col("VM"), min(nw, 20))
	bw := app.BarWidth
	for bw < 12 && w-width() >= 2 {
		col("CPU").w++
		col("MEM").w++
		bw++
	}
	if w-width() >= 18 {
		at := 0
		for i, c := range cols {
			if c.head == "MEM" {
				at = i + 1
			}
		}
		cols = append(cols[:at], append([]column{{"SCRATCH", 7, 0}, {"VAULT", 5, 0}}, cols[at:]...)...)
	}
	grow(col("SECURITY"), sw)
	grow(col("VM"), nw)
	grow(col("GPU"), 24)

	var head []string
	for _, c := range cols {
		if c.head == "UP" || c.head == "SCRATCH" || c.head == "VAULT" {
			head = append(head, rcell(c.head, c.w))
		} else {
			head = append(head, cell(c.head, c.w))
		}
	}
	lines := []string{m.fit([]seg{{" " + strings.Join(head, "  "), term.AnsiBold + term.AnsiBrightBlue}}, w, false, "")}
	lines = append(lines, m.fit([]seg{{" " + strings.Repeat("─", max(0, w-2)), term.AnsiDim}}, w, false, ""))
	room := body - 2
	foot := len(m.vms) > room && room >= 2 // say where the window is in a longer list
	if foot {
		room--
	}
	start := 0
	if m.sel >= room {
		start = m.sel - room + 1
	}
	for i := start; i < len(m.vms) && len(lines) < 2+room; i++ {
		v := m.vms[i]
		stopped := v.State == helperipc.StateStopped
		var segs []seg
		if i == m.sel {
			segs = append(segs, seg{m.selMarker(), term.AnsiBold + term.AnsiBrightBlue})
		} else {
			segs = append(segs, seg{" ", ""})
		}
		for ci, c := range cols {
			text, style := "-", term.AnsiDim
			if !stopped || c.head == "VM" || c.head == "STATE" || c.head == "IMAGE" || c.head == "OWNER" {
				switch c.head {
				case "VM":
					text, style = app.LabelAndHost(v.Label, v.Name), term.AnsiBold+term.AnsiBrightWhite
					// Without room for both, the label says which VM it is. Two VMs
					// can share a label, and then the hostname does.
					if textCells(term.Clean(text)) > c.w && v.Label != "" {
						if text = v.Label; labels[v.Label] > 1 {
							text = v.Name
						}
					}
				case "STATE":
					text, style = app.Shown(app.State(v)), app.StateStyle(v)
				case "HEALTH":
					text, style = app.Shown(app.Health(v)), app.HealthStyle(v)
				case "UP":
					text, style = "-", ""
					if v.Started != 0 {
						text = app.FormatUptime(m.now.Unix() - v.Started)
					}
				case "CPU":
					text, style = app.CPUBarW(v, bw)
				case "MEM":
					text, style = app.MemBarW(v, bw)
				case "SCRATCH":
					text, style = app.ScratchUse(v)
				case "VAULT":
					text, style = app.VaultUse(v)
				case "SECURITY":
					text, style = app.SecuritySummary(v), app.SecurityStyle(v)
					if len(app.SecurityIssues(v)) > 1 && c.w >= sw && sw > 8 {
						text = app.SecurityCell(v)
					}
				case "IMAGE":
					text, style = app.Dash(v.Image), term.AnsiCyan
				case "OWNER":
					text, style = app.Dash(v.Owner), term.AnsiBrightBlue
				case "FWD":
					if n := fcount[v.Name]; n > 0 {
						text, style = fmt.Sprint(n), term.AnsiGreen
					}
				case "GPU":
					text, style = app.Dash(strings.Join(v.GPUs, ",")), term.AnsiMagenta
				}
			}
			if c.head == "UP" || c.head == "SCRATCH" || c.head == "VAULT" {
				text = rcell(text, c.w)
			} else if c.head == "VM" || c.head == "IMAGE" {
				text = midCell(text, c.w)
			} else {
				text = cell(text, c.w)
			}
			segs = append(segs, seg{text, style})
			if ci < len(cols)-1 {
				segs = append(segs, seg{"  ", ""})
			}
		}
		whole := ""
		if i == m.sel {
			whole = stRev
		}
		lines = append(lines, m.fit(segs, w, true, whole))
	}
	if foot {
		lines = append(lines, m.fit([]seg{{fmt.Sprintf(" Rows %d to %d of %d", start+1, min(start+room, len(m.vms)), len(m.vms)), term.AnsiDim}}, w, false, ""))
	}
	return lines
}
