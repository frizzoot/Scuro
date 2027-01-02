package dashboard

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/screen"
)

// fakeSession is a terminal whose program the test plays.
type fakeSession struct {
	*screen.Screen
	in      strings.Builder
	back    int
	full    bool
	closed  chan struct{}
	changed chan struct{}
	done    chan struct{}
	exit    int
	err     error
}

func newFakeSession() *fakeSession {
	return &fakeSession{Screen: screen.New(10, 3), closed: make(chan struct{}), changed: make(chan struct{}, 1), done: make(chan struct{})}
}

func (f *fakeSession) send(b []byte) error {
	if f.full {
		return screen.ErrInputFull
	}
	f.in.Write(b)
	return nil
}

func (f *fakeSession) Key(k screen.Key) error { return f.send(f.Screen.Key(k)) }
func (f *fakeSession) Type(s string) error    { return f.send(screen.Typed(s)) }
func (f *fakeSession) Paste(s string) error   { return f.send(f.Screen.Paste(s)) }
func (f *fakeSession) Scroll(n int) error {
	f.back = min(max(f.back+n, 0), f.History())
	return nil
}
func (f *fakeSession) Changed() <-chan struct{} { return f.changed }
func (f *fakeSession) Done() <-chan struct{}    { return f.done }
func (f *fakeSession) Result() (int, error)     { return f.exit, f.err }
func (f *fakeSession) Close() error             { close(f.closed); return nil }
func (f *fakeSession) Frame() (screen.Frame, bool) {
	cols, rows := f.Size()
	out := screen.Frame{Cols: cols, Back: f.back, History: f.History(), Alternate: f.Alternate()}
	for y := range rows {
		out.Lines = append(out.Lines, f.Line(y-f.back))
	}
	out.CursorCol, out.CursorRow, out.CursorVisible = f.Cursor()
	out.CursorVisible = out.CursorVisible && f.back == 0
	return out, true
}

func (f *fakeSession) got() string {
	defer f.in.Reset()
	return f.in.String()
}

// terminalModel is Live View of analysis with an open shell in it.
func terminalModel(t *testing.T, w, h int) (*demoHost, *dashModel, *fakeSession) {
	t.Helper()
	d, m, _ := liveModel(t, w, h)
	m.nativeCursor = true
	m.allVMs[0].ExecState = "full"
	m.setVMs(m.allVMs)
	if hint := m.keyHint(200); !strings.Contains(hint, "O Open Shell") {
		t.Errorf("the key line: %s", hint)
	}
	if a := press(m, "O"); a != nil || !m.terminalTyping() {
		t.Fatalf("O: %+v, %q", a, m.status)
	}
	if out := plainRender(m); !strings.Contains(out, "SHELL") || !strings.Contains(out, "Connecting") || strings.Contains(out, "CONSOLE LOG") {
		t.Fatalf("before it is open:\n%s", out)
	}
	s := newFakeSession()
	m.terminalOpened(m.terminal, s, nil)
	m.render()
	return d, m, s
}

func (m *dashModel) input(s string) *app.DashAction {
	var act *app.DashAction
	m.inputBatch([]byte(s), func(a app.DashAction) { act = &a })
	return act
}

func TestLiveTerminalShowsItsPrograms(t *testing.T) {
	_, m, s := terminalModel(t, 160, 40)
	if cols, rows := s.Size(); cols != 80 || rows != m.terminal.rows || rows < 25 {
		t.Errorf("the size is %dx%d", cols, rows)
	}
	s.Write([]byte("$ ls\r\n\x1b[1;31;44mred\x1b[0m \x1b[38;2;1;2;3m漢字\x1b[0m\r\n$ "))
	out := m.render()
	for _, want := range []string{"\x1b[0;1;38;2;", "\x1b[0;38;2;1;2;3;48;2;15;16;19m漢"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q", want)
		}
	}
	lines := strings.Split(plainRender(m), "\n")
	for _, want := range []string{"│$ ls ", "│red 漢字 ", "Active", "BLOCKED REQUESTS", "Ctrl-]  Live View Keys", "Ctrl-] N  Block Network"} {
		if !strings.Contains(strings.Join(lines, "\n"), want) {
			t.Errorf("no %q in\n%s", want, strings.Join(lines, "\n"))
		}
	}
	if c := m.caret; !c.on || c.col != 3 || !strings.HasPrefix(lines[c.row], "│$  ") || !strings.HasPrefix(lines[c.row-1], "│red") {
		t.Errorf("the cursor is at %+v", c)
	}
	// Without the keys it has no cursor, and no color has its own rules.
	press(m, "\x1d")
	m.render()
	if m.caret.on {
		t.Error("the cursor shows while the keys go to Live View")
	}
	for depth, want := range map[int]string{depth256: "\x1b[0;38;5;", depth16: "\x1b[0;1;31;44mred"} {
		if m.depth = depth; !strings.Contains(m.render(), want) {
			t.Errorf("depth %d: no %q", depth, want)
		}
	}
	m.color = false
	s.Write([]byte("\x1b[7;32mbar\x1b[m"))
	if out := m.render(); !strings.Contains(out, "\x1b[7mbar\x1b[0m") || strings.Contains(out, "32m") {
		t.Error("without color")
	}
}

func TestLiveTerminalKeys(t *testing.T) {
	_, m, s := terminalModel(t, 160, 40)
	draws := func(in string) bool {
		return m.inputBatch([]byte(in), func(a app.DashAction) { t.Errorf("%q: %+v", in, a) })
	}
	for in, want := range map[string]string{
		"ls é漢\r":                                "ls é漢\r",
		"\x1b[A\x1bOB\x1b[1;5C":                  "\x1b[A\x1b[B\x1b[1;5C",
		"\x03\x04\x1a\x00":                       "\x03\x04\x1a\x00",
		"\x1b":                                   "\x1b",
		"\x1bb\x1b\x7f":                          "\x1bb\x1b\x7f",
		"\x1b[3~\x1b[15~\x1b[24;2~\x1b[Z\x1b[[A": "\x1b[3~\x1b[15~\x1b[24;2~\x1b[Z\x1bOP",
		"\x1b[?62;c\x1b[200":                     "",
	} {
		if draws(in) || s.got() != want && want != "" {
			t.Errorf("%q drew the screen, or gave something else", in)
		}
		if got := s.got(); got != "" {
			t.Errorf("%q also gave %q", in, got)
		}
	}
	s.Write([]byte("\x1b[?1h"))
	if draws("\x1b[A"); s.got() != "\x1bOA" {
		t.Error("the cursor keys do not follow the program")
	}

	// Ctrl-] gives the keys back. At once again it goes to the program.
	if !draws("a\x1d") || m.terminalTyping() || s.got() != "a" {
		t.Error("Ctrl-]")
	}
	if draws("\x1d"); !m.terminalTyping() || s.got() != "\x1d" {
		t.Error("Ctrl-] twice")
	}
	draws("\x1d\x1b[B")
	if m.live.sel == "" || s.got() != "" {
		t.Error("Down goes to the program, after Ctrl-]")
	}
	if draws("\x1d"); !m.terminalTyping() || s.got() != "" {
		t.Error("a later Ctrl-] is sent")
	}
	draws("\x1d\tx")
	if !m.terminalTyping() || s.got() != "x" {
		t.Error("Tab does not go to the terminal")
	}

	// The network block stays in reach.
	if draws("\x1dN"); m.mode != modeConfirm || m.confirm == nil || m.confirm.Req.ControlAction != helperipc.ControlNetworkBlock {
		t.Fatalf("Ctrl-] N: mode %v, %+v", m.mode, m.confirm)
	}
	draws("n\t")
	s.full = true
	if !draws("y") || !m.statusE || !strings.Contains(m.status, "do not read") && !strings.Contains(m.status, "does not read") {
		t.Errorf("input that is not taken: %q", m.status)
	}
}

func TestLiveTerminalScrolls(t *testing.T) {
	_, m, s := terminalModel(t, 160, 40)
	for i := range 100 {
		s.Write([]byte("\r\nline " + string(rune('a'+i%26))))
	}
	m.input("\x1b[5;2~")
	if m.render(); s.back != m.terminal.rows-1 || m.caret.on || !strings.Contains(plainRender(m), "Lines Back") {
		t.Errorf("Shift-PgUp: %d back", s.back)
	}
	m.input("\x1b[6;2~\x1b[<64;5;15M")
	if s.back != 3 || s.got() != "" {
		t.Errorf("the wheel: %d back", s.back)
	}
	m.render()
	m.input("\x1d\x1b[F")
	if s.back != 0 {
		t.Error("End does not show the newest line")
	}
	m.input("\x1b[5~")
	if s.back != m.h/2 || m.live.logOff != 0 {
		t.Error("PgUp scrolls the log")
	}
	// A full-screen program gets the keys, and only from the person in it.
	s.back = 0
	s.Write([]byte("\x1b[?1049h"))
	m.render()
	m.input("\x1b[5~\x1b[<64;5;15M")
	if s.back != 0 || s.got() != "" {
		t.Error("scrolled a full-screen program from Live View")
	}
	m.input("\t\x1b[5;2~")
	if s.got() != "\x1b[5;2~" {
		t.Error("a full-screen program does not get Shift-PgUp")
	}
}

func TestLiveTerminalPaste(t *testing.T) {
	_, m, s := terminalModel(t, 160, 40)
	paste := func(text string) { m.input(pasteStart + text + pasteEnd) }
	if paste("echo a"); s.got() != "echo a" || m.mode != modeInfo {
		t.Error("one line")
	}
	s.Write([]byte("\x1b[?2004h"))
	for _, text := range []string{"rm x\n", "a\rb"} {
		paste(text)
		if m.mode != modeConfirm || s.got() != "" {
			t.Fatalf("%q is sent without a question", text)
		}
		m.input("n")
		if m.mode != modeInfo || s.got() != "" || !m.terminalTyping() {
			t.Errorf("%q: mode %v after no", text, m.mode)
		}
		m.terminal.typing = true
	}
	m.input("\x1b[200~\nls -l\x1b[31m /\nrm x\x1b[201~\r")
	if s.got() != "" || m.mode != modeInfo {
		t.Error("the Enter after a paste answers the question with yes")
	}
	paste("\nls -l /\nrm x")
	if out := plainRender(m); !strings.Contains(out, "Paste 3 lines") || !strings.Contains(out, "ls -l /") {
		t.Errorf("the question:\n%s", out)
	}
	if m.input("y"); s.got() != "\x1b[200~\rls -l /\rrm x\x1b[201~" {
		t.Error("the text is not sent after yes")
	}
	m.input(pasteStart + strings.Repeat("x", maxPaste+1000))
	if m.input(pasteEnd); s.got() != "" || !strings.Contains(m.status, "64 KiB") {
		t.Errorf("a long text: %q", m.status)
	}
	if m.input("z"); s.got() != "z" {
		t.Error("the keys after a long text")
	}
}

// Whatever leads away from Live View asks first, because it ends the programs.
func TestLiveTerminalAsksBeforeItCloses(t *testing.T) {
	for _, k := range []string{"\x1b", "q", "w", "i", "3", "!", "]", "\x1b[D", ">", "l", "f", "n", "\x03", "\x1b[<0;30;2M"} {
		_, m, s := terminalModel(t, 160, 40)
		m.input("\x1d")
		m.render()
		m.drawn = strings.Split(m.render(), "\n")
		want := *m
		if a := m.input(k); a != nil || m.mode != modeConfirm || m.terminal == nil || m.quit || !m.liveShown() {
			t.Errorf("%q: %+v, mode %v, quit %v", k, a, m.mode, m.quit)
			continue
		}
		if out := plainRender(m); !strings.Contains(out, "the terminal of analysis? The programs") || !strings.Contains(out, "SHELL") {
			t.Errorf("%q:\n%s", k, out)
		}
		m.input("n")
		if m.mode != modeInfo || m.terminal == nil || m.infoVM != want.infoVM || m.live.instance != want.live.instance {
			t.Errorf("%q, then no: mode %v", k, m.mode)
		}
		m.drawn = strings.Split(m.render(), "\n")
		m.input(k)
		m.input("y")
		if m.terminal != nil || m.mode == modeConfirm || !m.quit && m.liveShown() && m.infoVM == want.infoVM {
			t.Errorf("%q, then yes: mode %v, still there", k, m.mode)
		}
		if s.got() != "" {
			t.Errorf("%q went to the program", k)
		}
	}
	// What stays in Live View does not ask, and a question is not asked twice.
	_, m, _ := terminalModel(t, 160, 40)
	for _, k := range []string{"\x1d", "L", "L", "L", "L", "+", "\x1b[B", "\x1b", "m", "\x1b", "?", "\x1b", "a", "\x1b"} {
		if m.input(k); m.terminal == nil || m.mode == modeConfirm {
			t.Fatalf("%q: mode %v", k, m.mode)
		}
	}
	m.input("q")
	if m.input("\x03"); !m.quit {
		t.Error("Ctrl-C on the question does not quit")
	}
}

func TestLiveTerminalEnds(t *testing.T) {
	for _, c := range []struct {
		exit   int
		err    error
		long   bool
		status string
		stays  bool
	}{
		{0, nil, false, "Shell ended in analysis", false},
		{1, nil, true, "Shell ended in analysis with status 1", false},
		{127, nil, false, "Shell ended in analysis with status 127", true},
		{0, errors.New("the connection ended"), true, "The terminal of analysis ended. The connection ended", true},
	} {
		_, m, s := terminalModel(t, 160, 40)
		s.Write([]byte("last words"))
		s.exit, s.err = c.exit, c.err
		if c.long {
			m.terminal.opened = time.Now().Add(-time.Hour)
		}
		m.terminalNews()
		if m.terminal == nil || m.terminal.ended {
			t.Fatal("it ended before its programs")
		}
		close(s.done)
		m.terminalNews()
		status := m.status
		out := plainRender(m)
		if status != c.status || (m.terminal != nil) != c.stays || strings.Contains(out, "last words") != c.stays {
			t.Errorf("%+v: %q, %v\n%s", c, status, m.terminal, out)
		}
		if !c.stays {
			continue
		}
		if m.input("x\x1d"); s.got() != "" || m.terminal != nil || m.mode != modeInfo {
			t.Errorf("x does not close what has ended: mode %v", m.mode)
		}
	}
	_, m, _ := terminalModel(t, 160, 40)
	m.terminal.session = nil
	m.terminalOpened(m.terminal, nil, errors.New("exec in analysis: the guest agent is too old"))
	if m.terminal != nil || m.status != "Cannot open a terminal in analysis. The guest agent is too old" || !m.statusE {
		t.Errorf("not opened: %q", m.status)
	}
	// The boot on show ended, and the person goes on to the next one.
	d, m, _ := terminalModel(t, 160, 40)
	m.live.instance = "another"
	if m.keepTerminal(); m.terminal != nil {
		t.Error("the terminal of another boot stays")
	}
	_ = d
}

func TestLiveTerminalNeedsPermission(t *testing.T) {
	_, m, _ := liveModel(t, 160, 40)
	m.readOnly = true
	if press(m, "O"); m.terminal != nil || !strings.Contains(m.status, "Read-only") {
		t.Errorf("read-only: %q", m.status)
	}
	m.readOnly = false
	m.allVMs[0].ExecState = "disabled"
	if press(m, "O"); m.terminal != nil || !strings.Contains(m.status, "does not let this host run commands") {
		t.Errorf("no exec: %q", m.status)
	}
	// A dashboard that locks after a pause takes the keys from the terminal.
	_, m, s := terminalModel(t, 160, 40)
	m.set.IdleLockMinutes = 1
	m.checkIdle(demoNow.Add(time.Hour))
	m.input("s\r")
	if s.got() != "" || m.terminalTyping() || m.terminal == nil || !m.readOnly {
		t.Error("typed in a locked dashboard")
	}
	m.input("u\tls")
	if s.got() != "ls" {
		t.Errorf("after u: typing %v, %q", m.terminalTyping(), m.status)
	}
}

// A question that comes up while the person types is not answered by it.
func TestLiveTerminalLateQuestion(t *testing.T) {
	_, m, s := terminalModel(t, 160, 40)
	m.askDo("Allow it?", func() *app.DashAction { t.Error("allowed"); return nil })
	m.deafUntil = m.now.Add(deafFor)
	m.input("yes\r")
	if m.mode != modeConfirm || s.got() != "" {
		t.Errorf("mode %v", m.mode)
	}
}

func TestLiveTerminalMouse(t *testing.T) {
	_, m, s := terminalModel(t, 160, 40)
	at := func(text string) string {
		m.drawn = strings.Split(m.render(), "\n")
		for i, l := range strings.Split(plainRender(m), "\n") {
			if j := strings.Index(l, text); j >= 0 {
				return "\x1b[<0;" + strconv.Itoa(textCells(l[:j])+1) + ";" + strconv.Itoa(i+1) + "M"
			}
		}
		t.Fatalf("no %q", text)
		return ""
	}
	m.input(at("github.com:22"))
	if m.terminalTyping() || m.netRowAt(m.live.sel) != "github.com:22" {
		t.Error("a press beside the terminal")
	}
	m.input(at("SHELL"))
	if !m.terminalTyping() {
		t.Error("a press on the terminal")
	}
	m.input(at("Ctrl-]  Live View Keys"))
	if m.terminalTyping() || m.mode != modeInfo {
		t.Error("a press on Live View Keys")
	}
	m.input(at("Tab "))
	if !m.terminalTyping() {
		t.Error("a press on Use Terminal")
	}
	m.input(at("Ctrl-] N  Block Network"))
	if m.mode != modeConfirm || s.got() != "" {
		t.Errorf("a press on Block Network: mode %v", m.mode)
	}
}

func TestLiveTerminalSizes(t *testing.T) {
	_, m, s := terminalModel(t, 160, 40)
	s.Write([]byte(strings.Repeat("漢字 text \x1b[32mgreen\x1b[m ", 200)))
	for _, layout := range []int{liveBalanced, liveFocusTerminal, liveFocusNetwork, liveFocusLog} {
		for _, depth := range []int{depthTrue, depth16} {
			for w := 20; w <= 180; w += 16 {
				for _, h := range []int{6, 10, 14, 18, 24, 40} {
					m.w, m.h, m.depth, m.liveLayout = w, h, depth, layout
					frame := strings.Split(strings.TrimRight(plainRender(m), "\n"), "\n")
					if len(frame) > h {
						t.Fatalf("%dx%d layout %d: %d lines", w, h, layout, len(frame))
					}
					for _, l := range frame {
						if n := textCells(l); n > w {
							t.Fatalf("%dx%d layout %d: %d columns: %q", w, h, layout, n, l)
						}
					}
					if c := m.caret; c.on && (c.row < m.terminal.box.top || c.row >= m.terminal.box.bottom || c.col >= m.terminal.box.right) {
						t.Fatalf("%dx%d layout %d: the cursor is at %+v", w, h, layout, c)
					}
				}
			}
		}
	}
	m.w, m.h, m.liveLayout = 80, 24, liveBalanced
	m.render()
	if cols, rows := s.Size(); cols < 78 || rows < 14 {
		t.Errorf("a window of 80x24 gives %dx%d", cols, rows)
	}
}

func TestTerminalHost(t *testing.T) {
	defer func(f func(string, string, bool, int, int) (terminalSession, error)) { openLiveSession = f }(openLiveSession)
	synctest.Test(t, func(t *testing.T) {
		type open struct {
			cols, rows int
			ssh        bool
		}
		var opened []open
		s := newFakeSession()
		openLiveSession = func(name, instance string, ssh bool, cols, rows int) (terminalSession, error) {
			opened = append(opened, open{cols, rows, ssh})
			time.Sleep(time.Second)
			return s, nil
		}
		h, m := newTerminalHost(), &dashModel{}
		m.terminal = &liveTerminal{name: "a", ssh: true}
		h.follow(m.terminal)
		m.terminal.cols, m.terminal.rows = 80, 20
		h.follow(m.terminal)
		h.follow(m.terminal)
		h.answer(m, <-h.opened)
		if len(opened) != 1 || opened[0] != (open{80, 20, true}) || m.terminal.session != s || h.changed == nil {
			t.Errorf("%+v, %+v", opened, m.terminal)
		}
		now := time.Now()
		if !h.due(now.Add(-time.Second)) || h.due(now) || h.due(now) {
			t.Error("due")
		}
		if <-h.later.C; time.Since(now) != terminalEvery {
			t.Error("later")
		}
		m.terminal = nil
		h.follow(nil)
		<-s.closed
		if h.changed != nil {
			t.Error("the news of a closed session is read")
		}

		// A session that opens after the person left is closed.
		s = newFakeSession()
		m.terminal = &liveTerminal{name: "b", cols: 1, rows: 1}
		h.follow(m.terminal)
		m.terminal = nil
		h.follow(nil)
		h.answer(m, <-h.opened)
		<-s.closed
		if m.terminal != nil || m.status != "" {
			t.Errorf("%+v %q", m.terminal, m.status)
		}
		s = newFakeSession()
		h.follow(&liveTerminal{name: "c", cols: 1, rows: 1})
		h.close()
		<-s.closed
	})
}
