package dashboard

import (
	"bytes"
	"fmt"
	"strings"
	"unicode/utf8"

	"scuro/internal/app"
	"scuro/internal/daemon"
)

// What the terminal can show, and the drawing that depends on it. Everything
// here falls back to what every terminal does: a terminal that does not know
// a mode ignores the request for it, and the finer characters and colours are
// used only where the environment says they are safe.

// Colour depths. The zero value is 24-bit, which is what a theme is made of.
const (
	depthTrue = iota // 24-bit colour
	depth256         // the 256-colour table
	depth16          // the terminal's own sixteen colours: themes are off
)

// termCaps reads from the environment how many colours a theme may use, and
// whether the finer characters (eighth blocks, braille) can be drawn: they
// need a UTF-8 locale and a font that has them, which the Linux console's
// does not.
func termCaps(getenv func(string) string) (depth int, fine bool) {
	term := getenv("TERM")
	ct := strings.ToLower(getenv("COLORTERM"))
	console := term == "linux" || strings.HasPrefix(term, "vt")
	switch {
	case console || term == "dumb":
		depth = depth16
	case ct == "truecolor" || ct == "24bit" || strings.Contains(term, "direct") || strings.Contains(term, "truecolor"):
		depth = depthTrue
	case getenv("TERM_PROGRAM") == "Apple_Terminal":
		depth = depth256
	case strings.Contains(term, "256color") || strings.Contains(term, "kitty") || strings.Contains(term, "ghostty") ||
		term == "alacritty" || term == "foot" || term == "wezterm":
		depth = depthTrue
	default:
		depth = depth256
	}
	locale := ""
	for _, k := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if locale = getenv(k); locale != "" {
			break
		}
	}
	locale = strings.ToLower(locale)
	utf := strings.Contains(locale, "utf-8") || strings.Contains(locale, "utf8")
	return depth, utf && !console
}

// color256 is the entry of the 256-colour table nearest to a 24-bit colour:
// one of the 6x6x6 colours, or one of the 24 greys when that is closer.
func color256(c uint32) int {
	r, g, b := int(c>>16&0xff), int(c>>8&0xff), int(c&0xff)
	steps := [6]int{0, 95, 135, 175, 215, 255}
	near := func(v int) int {
		at := 0
		for i, s := range steps {
			if abs(s-v) < abs(steps[at]-v) {
				at = i
			}
		}
		return at
	}
	ri, gi, bi := near(r), near(g), near(b)
	dist := func(x, y, z int) int { return (x-r)*(x-r) + (y-g)*(y-g) + (z-b)*(z-b) }
	gray := max(0, min((r+g+b)/3-8+5, 238)) / 10 // 0 to 23: 8, 18, ... 238
	gv := 8 + 10*gray
	if dist(gv, gv, gv) < dist(steps[ri], steps[gi], steps[bi]) {
		return 232 + gray
	}
	return 16 + 36*ri + 6*gi + bi
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

// historyLen is how many readings of the host's use are kept for its graphs:
// two per cell of a graph as wide as a usage bar with its percentage.
const (
	historyCells = 15
	historyLen   = 2 * historyCells
)

// pushHistory adds a reading (0 to 100) to a history, dropping the oldest.
func pushHistory(h []int, v int) []int {
	h = append(h, max(0, min(v, 100)))
	if len(h) > historyLen {
		h = h[len(h)-historyLen:]
	}
	return h
}

// brailleGraph draws readings (0 to 100) as a filled graph one row high, two
// readings per cell and four heights, the newest at the right edge.
func brailleGraph(vals []int, cells int) string {
	if len(vals) > 2*cells {
		vals = vals[len(vals)-2*cells:]
	}
	// Dots of one cell from the bottom up: left column, right column.
	dots := [2][4]rune{{0x40, 0x04, 0x02, 0x01}, {0x80, 0x20, 0x10, 0x08}}
	out := make([]rune, cells)
	for i := range out {
		out[i] = 0x2800
	}
	off := 2*cells - len(vals)
	for i, v := range vals {
		level := max(1, min((v*4+50)/100, 4)) // a reading always shows
		at := off + i
		for d := 0; d < level; d++ {
			out[at/2] |= dots[at%2][d]
		}
	}
	return string(out)
}

// Mouse reporting: presses and the wheel, in the SGR form. A terminal without
// it sends nothing and the keys work as always.
const (
	mouseOn  = "\033[?1000h\033[?1006h"
	mouseOff = "\033[?1006l\033[?1000l"
)

// Bracketed paste: the terminal marks pasted text, so a line break in it is
// never taken for Enter, and nothing in it for a key. A terminal without it
// sends the text as if typed.
const (
	pasteOn    = "\033[?2004h"
	pasteOff   = "\033[?2004l"
	pasteStart = "\033[200~"
	pasteEnd   = "\033[201~"
	maxPaste   = 64 << 10 // longer pastes are refused whole
)

// Synchronized output: the terminal shows a frame only when it is complete.
const (
	syncBegin = "\033[?2026h"
	syncEnd   = "\033[?2026l"
)

// mouseEvent turns a mouse report into a key: buttons 64 and 65 are the wheel,
// 0 a press of the left button at column x, row y (from 1).
func mouseEvent(btn, x, y int, press bool) (dashKey, bool) {
	switch {
	case btn&^(4|8|16) == 64:
		return dashKey{code: keyWheelUp, x: x, y: y}, true
	case btn&^(4|8|16) == 65:
		return dashKey{code: keyWheelDown, x: x, y: y}, true
	case btn == 0 && press:
		return dashKey{code: keyClick, x: x, y: y}, true
	}
	return dashKey{}, false
}

// pendingInput is the unfinished escape sequence at the end of a read, to be
// put in front of the next one, so a mouse report cut in two is not taken for
// typed characters. full says the read filled its buffer. A lone ESC stays the
// Esc key.
func pendingInput(b []byte, full bool) int {
	for i := len(b) - 1; i >= 0 && i >= len(b)-utf8.UTFMax; i-- {
		if utf8.RuneStart(b[i]) {
			if !utf8.FullRune(b[i:]) {
				return len(b) - i // a character cut in two
			}
			break
		}
	}
	for i := len(b) - 1; i >= 0 && i >= len(b)-24; i-- {
		if b[i] != 0x1b {
			continue
		}
		t := b[i:]
		if len(t) >= 3 && t[1] == '[' && t[2] == 'M' {
			if len(t) < 6 {
				return len(t)
			}
			return 0
		}
		for _, c := range t[min(2, len(t)):] {
			if c >= 0x40 && c <= 0x7e {
				return 0 // complete
			}
		}
		if (len(t) >= 3 && t[1] == '[' && csiParams(t[2:])) || (full && (len(t) == 1 || t[1] == '[')) {
			return len(t) // a mouse report or paste mark cut in two
		}
		return 0
	}
	return 0
}

// csiParams: b is only the parameter bytes of a control sequence, so more
// of it is still to come.
func csiParams(b []byte) bool {
	for _, c := range b {
		if c < 0x30 || c > 0x3f {
			return false
		}
	}
	return true
}

// inputBatch invalidates click coordinates after each input. Another click
// from the same read still describes the old frame, even if the selection,
// screen or confirmation has already changed.
//
// Pasted text, between the marks of a bracketed paste, is one key however
// many reads it spans, and none of it is read as keys. What follows the end
// mark is keys again.
//
// What a person types in the terminal of Live View changes nothing else, so
// acted is then false and the screen needs no drawing.
func (m *dashModel) inputBatch(b []byte, call func(app.DashAction)) (acted bool) {
	feed := func(k dashKey) bool {
		a := m.key(k)
		m.drawn, acted = nil, true
		if a != nil {
			call(*a)
		}
		return !m.quit
	}
	for len(b) > 0 {
		if m.pasting {
			m.paste = append(m.paste, b...)
			end := bytes.Index(m.paste, []byte(pasteEnd))
			if end < 0 {
				if len(m.paste) > maxPaste+len(pasteEnd) {
					// Too long: kept no longer, and refused when it ends.
					keep := len(pasteEnd) - 1
					wipeBytes(m.paste[:len(m.paste)-keep])
					m.paste, m.pasteLong = append(m.paste[:0], m.paste[len(m.paste)-keep:]...), true
				}
				return acted
			}
			rest := append([]byte(nil), m.paste[end+len(pasteEnd):]...)
			m.pasted = m.paste[:end] // what keyPaste takes
			more := feed(dashKey{code: keyPaste})
			wipeBytes(m.paste)
			m.paste, m.pasted, m.pasting, m.pasteLong = m.paste[:0], nil, false, false
			if !more {
				return acted
			}
			b = rest
			continue
		}
		start := bytes.Index(b, []byte(pasteStart))
		keys := b
		if start >= 0 {
			keys = b[:start]
		}
		for len(keys) > 0 {
			var k dashKey
			n := 0
			if m.terminalTyping() {
				status := m.status
				k, n = m.typed(keys)
				acted = acted || m.status != status // why it was not sent
			} else if k, n = nextKey(keys); m.now.Before(m.deafUntil) {
				k = dashKey{}
			}
			keys = keys[n:]
			if k.code != keyNone && !feed(k) {
				return acted
			}
		}
		if start < 0 {
			return acted
		}
		m.pasting = true
		b = b[start+len(pasteStart):]
	}
	return acted
}

// wipeBytes overwrites b: pasted text can be a secret.
func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// mouseKey acts on a mouse key. The wheel scrolls or moves like the arrow
// keys. A press on a tab opens that screen, on a section name that section,
// on an entry of the key line does what its key does; a press on a row of the
// list with the selection bar moves the bar there, and on the bar itself opens
// the row. While text is typed or a question is open only the key line works.
func (m *dashModel) mouseKey(k dashKey) *app.DashAction {
	typing := false
	switch m.mode {
	case modeInput, modeText, modeTypeConfirm, modeConfirm:
		typing = true
	}
	if k.code == keyClick && m.clickTerminal(k.y-1, k.x-1) {
		return nil
	}
	// The key line answers a press anywhere: a press on "n New" is the key n,
	// on "y Confirm" the key y. It is the only part that works while text is
	// typed or a question is open.
	if k.code == keyClick && len(m.drawn) > 0 && k.y-1 == len(m.drawn)-1 {
		return m.clickKeyLine(k.x - 1)
	}
	if typing {
		return nil
	}
	// While a floating dialog is active, capture all wheel and click input
	// inside the dialog bounds so backdrop clicks can never reach the screen
	// behind it.
	if m.dialogBox.active {
		if k.code == keyWheelUp || k.code == keyWheelDown {
			if m.mode == modeMenu {
				return m.wheel(k.code == keyWheelUp)
			}
			return nil
		}
		if k.code == keyClick {
			row := k.y - 1
			col := k.x - 1
			for _, ch := range m.dialogBox.choices {
				if row == ch.row && col >= ch.start && col < ch.end {
					if m.menu.sel == ch.idx {
						return m.key(dashKey{code: keyEnter})
					}
					m.menu.sel = ch.idx
					return nil
				}
			}
		}
		return nil
	}
	switch k.code {
	case keyWheelUp, keyWheelDown:
		if m.mode == modeInfo && m.infoSec == detLive {
			return m.liveWheel(k.code == keyWheelUp, k.x-1)
		}
		return m.wheel(k.code == keyWheelUp)
	}
	row := k.y - 1
	if row < 0 || row >= len(m.drawn)-2 {
		return nil
	}
	screen := isScreenMode(m.mode)
	if row == 1 {
		// A tab opens its screen, also from a page of another screen.
		switch m.mode {
		case modeInfo, modeLogs, modeVault, modeSecret, modePolicy:
			// These pages share the screens' navigation keys.
		default:
			if !screen {
				return nil
			}
		}
		if g := m.tabAt(k.x - 1); g >= 0 && (g != m.screen() || !screen) {
			m.dropBack() // a deliberate move, as with the screen's key
			return m.gotoScreen(g)
		}
		return nil
	}
	if row == 2 {
		if !screen && m.mode != modeInfo && m.mode != modeLogs {
			return nil
		}
		if a, ok := m.clickSectionRow(k.x - 1); ok {
			return a
		}
		return nil
	}
	if m.mode == modeConfirm || m.mode == modeTypeConfirm || (m.overlayStart > 0 && row >= m.overlayStart) {
		return nil
	}
	if m.mode == modeLaunch && !m.nv.review {
		// The New VM form has blank and note lines between its items,
		// which the list finder below would take for the end of the list.
		line := row - 3 + m.nv.top
		if line < 0 || line >= len(m.nv.lines) || m.nv.lines[line] < 0 {
			return nil
		}
		item := m.nv.lines[line]
		if item == nvActions {
			return m.nvClickAction(k.x - 1)
		}
		if item == m.nv.sel {
			return m.key(dashKey{code: keyEnter})
		}
		m.nv.sel = item
		return nil
	}
	if m.mode == modeInfo && m.infoSec == detLive {
		return m.liveClick(row, k.x-1)
	}
	sel, top, bottom := selectionBlock(m.drawn)
	if sel < 0 || row < top || row > bottom {
		return nil
	}
	if row == sel {
		return m.key(dashKey{code: keyEnter})
	}
	step := dashKey{code: keyDown}
	if row < sel {
		step.code = keyUp
	}
	var last *app.DashAction
	for n := abs(row - sel); n > 0; n-- {
		if a := m.key(step); a != nil {
			last = a
		}
	}
	return last
}

// tabAt is the screen whose tab covers column x (from 0), or -1.
func (m *dashModel) tabAt(x int) int {
	if len(m.tabHits) > 0 {
		for _, h := range m.tabHits {
			if x >= h.start && x < h.end {
				return h.idx
			}
		}
		return -1
	}
	segs, _ := m.tabSegs()
	at, g := 0, 0
	for _, sg := range segs {
		n := textCells(sg.s)
		if strings.TrimSpace(sg.s) != "" {
			if x >= at && x < at+n {
				return g
			}
			g++
		}
		at += n
	}
	return -1
}

// isSelectedRow reports whether a drawn row is highlighted as the active
// selection, whether rendered with reverse video (unthemed / 16-color /
// NO_COLOR) or with a themed surface and leading gutter marker.
func isSelectedRow(line string) bool {
	if strings.Contains(line, stRev) {
		return true
	}
	// Skip leading SGR sequences and inspect the 1-cell selection gutter.
	i := 0
	for i < len(line) && line[i] == '\033' && i+1 < len(line) && line[i+1] == '[' {
		j := i + 2
		for j < len(line) && line[j] != 'm' {
			j++
		}
		if j >= len(line) {
			break
		}
		i = j + 1
	}
	rest := line[i:]
	return strings.HasPrefix(rest, "▎") || strings.HasPrefix(rest, ">")
}

// selectionBlock finds the selection bar on a drawn screen (the row in
// reverse video or themed selection) and the rows of its list: from under the
// rule above it to the last row before an empty one. sel is -1 when there is
// no bar.
func selectionBlock(lines []string) (sel, top, bottom int) {
	sel = -1
	end := len(lines) - 2 // the status and key lines are not rows
	for i := 3; i < end; i++ {
		if isSelectedRow(lines[i]) {
			sel = i
			break
		}
	}
	if sel < 0 {
		return -1, 0, 0
	}
	isRow := func(i int) bool {
		l := lines[i]
		return strings.TrimSpace(l) != "" && !strings.Contains(l, "───")
	}
	top, bottom = sel, sel
	for top-1 >= 3 && isRow(top-1) {
		top--
	}
	for bottom+1 < end && isRow(bottom+1) {
		bottom++
	}
	return sel, top, bottom
}

// caretPos is where the terminal's own cursor goes: on the cell where the
// next typed character lands (row and col from 0), or hidden when nothing
// is typed.
type caretPos struct {
	row, col int
	on       bool
}

// frameWith turns a drawn screen into what is written to the terminal. With
// prev (the rows of the last frame, same size) only the rows that changed are
// written; without it the whole screen is. base is the theme's colours, put
// in front of every row written so each stands alone. The terminal's cursor is
// shown at cur while text is typed, hidden otherwise. It is placed after the
// rows, still inside the synchronized frame, so it never shows half way, and
// it is moved back after a row was written. Nothing about it is sent when
// neither the rows nor the cursor changed. The terminal's own shape and blink
// are kept.
func frameWith(rows, prev []string, base string, cur, was caretPos) string {
	var b strings.Builder
	b.WriteString(syncBegin)
	wrote := len(prev) != len(rows)
	if len(prev) != len(rows) {
		b.WriteString("\033[H")
		for i, r := range rows {
			if i > 0 {
				b.WriteString("\n")
			}
			b.WriteString(base + r + "\033[K")
		}
		b.WriteString("\033[J")
	} else {
		for i, r := range rows {
			if r != prev[i] {
				fmt.Fprintf(&b, "\033[%d;1H%s%s\033[K", i+1, base, r)
				wrote = true
			}
		}
	}
	switch {
	case cur.on && (wrote || cur != was):
		fmt.Fprintf(&b, "\033[%d;%dH\033[?25h", cur.row+1, cur.col+1)
	case !cur.on && was.on:
		b.WriteString("\033[?25l")
	}
	b.WriteString(syncEnd)
	return b.String()
}

// pasteKey takes pasted text. It goes only into a field that takes text,
// and only as one line, without the line break that often ends a copied
// line: a line break never submits the field, and Enter is pressed apart.
// Pasted anywhere else (a list, a question, a typed confirmation) it is not
// read as keys. The text is used as bytes and never kept as a string, since
// it can be a secret.
func (m *dashModel) pasteKey(k dashKey) *app.DashAction {
	if m.terminalTyping() {
		m.pasteInTerminal()
		return nil
	}
	switch m.mode {
	case modeText, modeInput:
	case modeTypeConfirm:
		m.say("Type the name to confirm. Pasted text is not used here", true)
		return nil
	default:
		return nil
	}
	line := m.pasted
	if n := len(line); n > 0 && line[n-1] == '\n' {
		line = line[:n-1]
	}
	if n := len(line); n > 0 && line[n-1] == '\r' {
		line = line[:n-1]
	}
	switch {
	case m.pasteLong:
		m.say("The pasted text is too long. Nothing was added", true)
		return nil
	case bytes.ContainsAny(line, "\r\n"):
		m.say("Paste one line only. Nothing was added", true)
		return nil
	case m.mode == modeInput && len(m.in.buf)+len(line) > daemon.MaxSecretBytes:
		m.say("The pasted text is longer than 4096 bytes. Nothing was added", true)
		return nil
	}
	for len(line) > 0 {
		r, n := utf8.DecodeRune(line)
		line = line[n:]
		if r == utf8.RuneError || r < 0x20 || r == 0x7f {
			continue // a control character is not text
		}
		if m.mode == modeInput {
			m.inputKey(dashKey{code: keyRune, r: r})
		} else {
			m.textKey(dashKey{code: keyRune, r: r})
		}
	}
	return nil
}
