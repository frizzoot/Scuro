package dashboard

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/screen"
	"scuro/internal/term"
)

// The terminal inside Live View: a shell through the guest agent or a login
// over SSH, in the place of the console log. The screen package keeps what its
// programs show, so their output gives the person's terminal characters, colors
// and the place of the cursor, and nothing else.
//
// The session belongs to one boot and to Live View. It ends when the view
// closes, and the dashboard never starts it again by itself. While the person
// types in it every key goes to its programs, except Ctrl-].

// terminalSession is an open terminal (screen.Terminal). None of its methods
// waits for its programs, except Close.
type terminalSession interface {
	Key(screen.Key) error
	Type(string) error
	Paste(string) error
	Scroll(int) error
	Resize(cols, rows int)
	Frame() (screen.Frame, bool)
	Changed() <-chan struct{}
	Done() <-chan struct{}
	Result() (int, error)
	Close() error
}

// liveTerminal is the terminal of Live View. The loop opens and closes its
// session (terminalHost).
type liveTerminal struct {
	name, instance string
	ssh            bool
	session        terminalSession // nil until it is open
	opened         time.Time
	ended          bool // its programs have ended, and the last screen stays

	cols, rows int // the room for it, 0 before it was drawn
	frame      screen.Frame
	typing     bool // the keys go to its programs
	switched   bool // the last key was Ctrl-], which ended that

	box    struct{ top, bottom, left, right int } // where it is on the screen
	caret  caretPos
	styles terminalStyles
}

// kind names the session in a sentence.
func (t *liveTerminal) kind() string {
	if t.ssh {
		return "SSH"
	}
	return "Shell"
}

// terminalRuns reports that Live View has a terminal whose programs may run.
func (m *dashModel) terminalRuns() bool { return m.terminal != nil && !m.terminal.ended }

// terminalTyping reports that the keys go to the terminal now.
func (m *dashModel) terminalTyping() bool {
	return m.terminalRuns() && m.terminal.typing && m.mode == modeInfo && m.liveShown() && !m.readOnly
}

// terminalShown reports that the terminal has its place in this layout.
func (m *dashModel) terminalShown() bool {
	return m.terminal != nil && (m.liveLayout == liveBalanced || m.liveLayout == liveFocusTerminal)
}

// keepTerminal lets go of a terminal that Live View has no place for any more.
// The loop then ends its session.
func (m *dashModel) keepTerminal() {
	if t := m.terminal; t != nil && (!m.liveShown() || t.name != m.live.name || t.instance != m.live.instance) {
		m.terminal = nil
	}
	if m.terminal == nil && m.liveLayout == liveFocusTerminal {
		m.liveLayout = liveBalanced
	}
}

// openLiveTerminal is o (SSH) and O (a shell) in Live View.
func (m *dashModel) openLiveTerminal(ssh bool) {
	m.liveTarget() // the view can be as new as this key
	v, ok := app.VMOfName(m.allVMs, m.infoVM)
	why := ""
	switch t := m.terminal; {
	case !ok:
		why = "The VM is no longer in the list"
	case m.terminalRuns() && t.ssh != ssh:
		why = "Live View shows one terminal. Close it first"
	case m.terminalRuns():
		m.typeInTerminal()
		return
	case app.State(v) != helperipc.StateRunning:
		why = fmt.Sprintf("Open Terminal needs a running VM. %s is %s", term.Clean(v.Name), app.State(v))
	case ssh && !sshClient():
		why = "Install the SSH client on this host to open a terminal on " + term.Clean(v.Name)
	case ssh:
		why = noLogin(v)
	default:
		why = noShell(v)
	}
	switch {
	case why == "" && (v.Instance == "" || v.Instance != m.live.instance):
		why = term.Clean(v.Name) + " stopped or restarted"
	case why == "" && !m.mayChange():
		return
	}
	if why != "" {
		m.say(why, true)
		return
	}
	m.status = ""
	m.terminal = &liveTerminal{name: v.Name, instance: v.Instance, ssh: ssh}
	m.typeInTerminal()
}

// typeInTerminal gives the keys to the terminal.
func (m *dashModel) typeInTerminal() {
	if !m.terminalRuns() || !m.mayChange() {
		return
	}
	m.terminal.typing = true
	if !m.terminalShown() {
		m.liveLayout = liveBalanced
	}
}

// switchTerminal is Ctrl-]. It gives the keys back to Live View. Pressed again
// at once it sends Ctrl-] to the programs, and later it only returns to them.
func (m *dashModel) switchTerminal(again bool) {
	switch {
	case m.terminalTyping():
		m.terminal.typing, m.terminal.switched = false, true
	case m.terminalRuns() && m.mode == modeInfo:
		m.typeInTerminal()
		if again && m.terminalTyping() {
			m.sent(m.terminal.session.Key(screen.Key{Name: "]", Ctrl: true}))
		}
	}
}

// typed sends the first part of b to the terminal, and returns its length. What
// the dashboard acts on itself is returned too.
func (m *dashModel) typed(b []byte) (own dashKey, n int) {
	in, n := nextTerminalInput(b)
	m.lastKey = m.clockNow()
	t := m.terminal
	switch page := max(t.rows-1, 1); {
	case in.own.code != keyNone || t.session == nil:
		return in.own, n
	case in.text != "":
		m.sent(t.session.Type(in.text))
	case in.key == screen.Key{Name: "PageUp", Shift: true} && !t.frame.Alternate:
		m.sent(t.session.Scroll(page))
	case in.key == screen.Key{Name: "PageDown", Shift: true} && !t.frame.Alternate:
		m.sent(t.session.Scroll(-page))
	case in.key.Name != "":
		m.sent(t.session.Key(in.key))
	}
	return dashKey{}, n
}

// sent reports input that the terminal did not take.
func (m *dashModel) sent(err error) {
	if err != nil {
		m.say("Not sent: "+err.Error(), true)
	}
}

// pasteInTerminal sends pasted text. Each line of it could run as a command, so
// more than one line is a question, also for a program that says it can tell
// pasted text from typed text.
func (m *dashModel) pasteInTerminal() {
	t := m.terminal
	text := string(m.pasted)
	lines := screen.Lines(text)
	switch {
	case t.session == nil:
	case m.pasteLong:
		m.say(fmt.Sprintf("The pasted text is longer than %d KiB. Nothing was sent", maxPaste>>10), true)
	case lines == 1:
		m.sent(t.session.Paste(text))
	default:
		first := strings.TrimSpace(term.Clean(strings.TrimLeft(text, "\r\n")))
		first, _, _ = strings.Cut(first, "\n")
		m.askDo(fmt.Sprintf("Paste %d lines into the terminal of %s? Each line can run as a command. The first one is: %s",
			lines, term.Clean(t.name), string(clipRunes([]rune(first), 60, false))), func() *app.DashAction {
			if m.terminal == t && !t.ended {
				m.sent(t.session.Paste(text))
			}
			return nil
		})
	}
}

// askDo asks a question on the page that shows, and calls do after a yes.
func (m *dashModel) askDo(question string, do func() *app.DashAction) {
	m.mode, m.confirmBack = modeConfirm, m.mode
	m.confirm, m.confirmDo, m.prompt, m.promptDanger = nil, do, question, false
}

// closeTerminal is x: it ends the session, after a question while its programs run.
func (m *dashModel) closeTerminal() {
	t := m.terminal
	if t.ended {
		m.terminal = nil
		return
	}
	m.askDo(closeQuestion("Close", t), func() *app.DashAction {
		if m.terminal == t {
			m.terminal = nil
		}
		return nil
	})
}

func closeQuestion(what string, t *liveTerminal) string {
	return what + " the terminal of " + term.Clean(t.name) + "? The programs that run in it stop"
}

// keyBesideTerminal handles a key while the programs of a terminal may run. A
// key that leads away from Live View would end them, so it asks first and is
// pressed again after a yes.
func (m *dashModel) keyBesideTerminal(k dashKey) *app.DashAction {
	t, was := m.terminal, *m
	act := m.press(k)
	away := "Leave Live View and close"
	switch {
	case was.mode == modeConfirm:
		return act // the answer to a question, which can be this one
	case m.quit:
		away = "Quit the dashboard and close"
	case m.liveShown() && m.infoVM == t.name:
		return act
	}
	*m = was
	t.typing = false
	m.askDo(closeQuestion(away, t), func() *app.DashAction {
		m.terminal = nil
		// The mouse acts on the screen that the person pressed.
		m.drawn, m.dialogBox = was.drawn, was.dialogBox
		defer func() { m.drawn = nil }()
		return m.press(k)
	})
	return nil
}

// terminalOpened takes the session of t, or why there is none.
func (m *dashModel) terminalOpened(t *liveTerminal, s terminalSession, err error) {
	if err == nil {
		t.session, t.opened = s, time.Now()
		return
	}
	m.terminal = nil
	why := strings.TrimPrefix(err.Error(), "exec in "+t.name+": ")
	m.say("Cannot open a terminal in "+term.Clean(t.name)+". "+term.Sentence(term.Clean(why)), true)
}

// terminalNews looks if the programs of the terminal have ended. Its place goes
// back to the console log, unless the last screen may say what went wrong.
func (m *dashModel) terminalNews() {
	t := m.terminal
	if t == nil || t.session == nil || t.ended {
		return
	}
	select {
	case <-t.session.Done():
	default:
		return
	}
	exit, err := t.session.Result()
	name := term.Clean(t.name)
	text := t.kind() + " ended in " + name
	if t.ssh {
		text = "SSH ended for " + name
	}
	if exit != 0 {
		text += " with status " + strconv.Itoa(exit)
	}
	failed := exit != 0 && (time.Since(t.opened) < shortShell || t.ssh && exit == 255)
	if err == nil && !failed {
		m.terminal = nil
		m.sayResult(text, false)
		return
	}
	t.ended, t.typing = true, false
	if err != nil {
		text = "The terminal of " + name + " ended. " + term.Sentence(term.Clean(err.Error()))
	}
	m.sayResult(text, true)
}

// scrollTerminal shows older lines (positive) or newer ones. A full-screen
// program gets arrow keys for it, so only while the person types in it.
func (m *dashModel) scrollTerminal(by int) {
	t := m.terminal
	if t.session != nil && (!t.frame.Alternate || m.terminalTyping()) {
		m.sent(t.session.Scroll(by))
	}
}

// clickTerminal is a press of the mouse while Live View has a terminal: on it
// the keys go to its programs, and beside it they do not. done is true when the
// press means nothing else.
func (m *dashModel) clickTerminal(row, col int) (done bool) {
	if m.mode != modeInfo || !m.terminalRuns() {
		return false
	}
	t := m.terminal
	b := t.box
	if row >= b.top && row < b.bottom && col >= b.left && col < b.right {
		m.typeInTerminal()
		return true
	}
	t.typing = false
	return false
}

// terminalKeys are the entries of the key line for the terminal. Those with
// Ctrl-] in front say how to reach a key of Live View from it.
func (m *dashModel) terminalKeys() []hk {
	t := m.terminal
	switch {
	case t == nil || m.readOnly:
		return nil
	case t.ended:
		return []hk{{text: "x Close Terminal", short: "x Close"}}
	case !t.typing:
		return []hk{{text: "Tab Use Terminal", short: "Tab Terminal"}, {text: "x Close Terminal", short: "x Close", prio: 1}}
	}
	out := []hk{{text: "Ctrl-] Live View Keys", short: "Ctrl-] Keys"}}
	if v, ok := app.VMOfName(m.allVMs, t.name); ok && app.State(v) == helperipc.StateRunning {
		if networkBlocked(v) {
			out = append(out, hk{text: "Ctrl-] N Restore Network", short: "Ctrl-] N Restore"})
		} else {
			out = append(out, hk{text: "Ctrl-] N Block Network", short: "Ctrl-] N Block"})
		}
	}
	return append(out, hk{text: "Ctrl-] L Layout", prio: 1}, hk{text: "Shift-PgUp/PgDn Scroll", prio: 2})
}

// liveTerminalBox draws the terminal in a box of w columns and h rows, whose
// first row and column on the screen are top and left.
func (m *dashModel) liveTerminalBox(w, h, top, left int) []string {
	t := m.terminal
	edge := m.boxEdge(w)
	side := edge - 1 // the frame at the left and the right
	t.cols, t.rows = max(min(w-2*side, screen.MaxCols), 1), max(min(h-edge, screen.MaxRows), 1)
	t.box.top, t.box.bottom, t.box.left, t.box.right = top, top+h, left, left+w
	title, note := "SHELL", ""
	if t.ssh {
		title = "SSH"
	}
	if t.session == nil {
		return m.box(title, note, []boxRow{{segs: []seg{{" " + m.mark() + "Connecting", term.AnsiCyan}}}}, w, h)
	}
	if t.cols != t.frame.Cols || t.rows != len(t.frame.Lines) {
		t.session.Resize(t.cols, t.rows)
	}
	if f, ok := t.session.Frame(); ok {
		t.frame = f
	}
	f := t.frame
	typing := m.terminalTyping()
	switch {
	case t.ended:
		note = "Ended"
	case f.Back > 0:
		note = fmt.Sprintf("%d %s Back", f.Back, term.Plural(f.Back, "Line", "Lines"))
	case typing:
		note = "Active"
	}
	plain := m.terminalStyle(screen.Plain)
	rows := make([]boxRow, 0, len(f.Lines))
	for _, l := range f.Lines {
		var b boxRow
		free := t.cols
		for _, r := range l.Runs {
			if r.Cols > free {
				break // of a screen that had another size
			}
			b.segs = append(b.segs, seg{r.Text, m.terminalStyle(r.Style)})
			free -= r.Cols
		}
		if free > 0 {
			b.segs = append(b.segs, seg{strings.Repeat(" ", free), plain})
		}
		rows = append(rows, b)
	}
	if f.CursorVisible && typing && f.CursorRow < t.rows {
		t.caret = caretPos{row: top + 1 + f.CursorRow, col: left + side + min(f.CursorCol, t.cols-1), on: m.nativeCursor}
	}
	frame := term.AnsiDim
	if typing {
		frame = term.AnsiBrightCyan
	}
	return m.boxWith(title, note, rows, w, h, frame)
}

// terminalStyles keeps what terminalStyle made for one theme and depth.
type terminalStyles struct {
	theme  *themeSet
	depth  int
	styles map[screen.Style]string
}

// terminalStyle is how the person's terminal shows s. It is always one sequence
// of its own, so the colors that a theme gives the dashboard's texts do not
// change it. In a theme the sixteen colors are the ones of the theme.
func (m *dashModel) terminalStyle(s screen.Style) string {
	if !m.color {
		if s.Attr&screen.Inverse != 0 {
			return stRev
		}
		return ""
	}
	ts, c := m.activeTheme(), &m.terminal.styles
	if c.styles == nil || c.theme != ts || c.depth != m.depth || len(c.styles) > 4096 {
		*c = terminalStyles{ts, m.depth, map[screen.Style]string{}}
	}
	out, ok := c.styles[s]
	if !ok {
		out = m.newTerminalStyle(s, ts)
		c.styles[s] = out
	}
	return out
}

func (m *dashModel) newTerminalStyle(s screen.Style, ts *themeSet) string {
	if ts == nil && s == screen.Plain {
		return ""
	}
	if ts != nil {
		s.FG, s.BG = m.themedPair(s, ts)
	}
	var b strings.Builder
	b.WriteString("\033[0")
	for i, code := range []string{"1", "2", "3", "4", "7", "9"} {
		if s.Attr&(1<<i) != 0 {
			b.WriteString(";" + code)
		}
	}
	b.WriteString(m.colorParams(s.FG, 30) + m.colorParams(s.BG, 40) + "m")
	return b.String()
}

// themedPair is the text and the background of s in a theme. A theme can have
// dark shades for its light colors, so a pair of its colors gets the contrast
// that the theme's own texts have.
func (m *dashModel) themedPair(s screen.Style, ts *themeSet) (fg, bg screen.Color) {
	p, _ := paletteOf(m.themeName())
	canvas := &ts.s[surfCanvas]
	own := func(c screen.Color, plain uint32) (uint32, bool) {
		if c == screen.Default {
			return plain, true
		}
		return p.c[max(c, 0)&15], c < 16
	}
	text, ownText := own(s.FG, canvas.fg)
	back, ownBack := own(s.BG, canvas.bg)
	fg, bg = s.FG, s.BG
	if ownBack {
		bg = rgbColor(back)
	}
	if ownText {
		if ownBack {
			text = readable(text, back, m.depth)
		}
		fg = rgbColor(text)
	}
	return fg, bg
}

func rgbColor(c uint32) screen.Color {
	return screen.RGB(uint8(c>>16), uint8(c>>8), uint8(c))
}

// colorParams are the parameters that set c, which is as near as the person's
// terminal can show it. base is 30 for text and 40 for the background.
func (m *dashModel) colorParams(c screen.Color, base int) string {
	if c == screen.Default {
		return ""
	}
	if r, g, b, ok := c.RGB(); ok {
		if m.depth == depthTrue {
			return fmt.Sprintf(";%d;2;%d;%d;%d", base+8, r, g, b)
		}
		c = screen.Color(color256(uint32(r)<<16 | uint32(g)<<8 | uint32(b)))
	}
	if c >= 16 && m.depth == depth16 {
		c = nearest16(rgb256(int(c)))
	}
	switch {
	case c < 8:
		return fmt.Sprintf(";%d", base+int(c))
	case c < 16:
		return fmt.Sprintf(";%d", base+60+int(c)-8)
	}
	return fmt.Sprintf(";%d;5;%d", base+8, int(c))
}

// nearest16 is the color of the sixteen that is nearest to c, in the usual
// shades of a terminal.
func nearest16(c uint32) screen.Color {
	near, least := 0, 1<<30
	for i, x := range [16]uint32{0x000000, 0xcd0000, 0x00cd00, 0xcdcd00, 0x0000ee, 0xcd00cd, 0x00cdcd, 0xe5e5e5,
		0x7f7f7f, 0xff0000, 0x00ff00, 0xffff00, 0x5c5cff, 0xff00ff, 0x00ffff, 0xffffff} {
		d := 0
		for _, shift := range []uint{16, 8, 0} {
			part := int(c>>shift&0xff) - int(x>>shift&0xff)
			d += part * part
		}
		if d < least {
			near, least = i, d
		}
	}
	return screen.Color(near)
}
