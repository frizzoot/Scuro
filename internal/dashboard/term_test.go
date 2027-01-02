package dashboard

import (
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/term"
)

func TestTermCaps(t *testing.T) {
	env := func(kv ...string) func(string) string {
		return func(k string) string {
			for i := 0; i < len(kv); i += 2 {
				if kv[i] == k {
					return kv[i+1]
				}
			}
			return ""
		}
	}
	for _, c := range []struct {
		env   []string
		depth int
		fine  bool
	}{
		{[]string{"TERM", "xterm-256color", "LANG", "en_US.UTF-8"}, depthTrue, true},
		{[]string{"TERM", "xterm", "LANG", "C.utf8"}, depth256, true},
		{[]string{"TERM", "xterm", "COLORTERM", "truecolor"}, depthTrue, false},
		{[]string{"TERM", "linux", "LANG", "en_US.UTF-8"}, depth16, false},
		{[]string{"TERM", "linux", "COLORTERM", "truecolor", "LANG", "en_US.UTF-8"}, depth16, false},
		{[]string{"TERM", "vt100", "COLORTERM", "24bit"}, depth16, false},
		{[]string{"TERM", "dumb", "COLORTERM", "truecolor"}, depth16, false},
		{[]string{"TERM", "xterm-256color", "TERM_PROGRAM", "Apple_Terminal", "LC_ALL", "C", "LANG", "en_US.UTF-8"}, depth256, false},
	} {
		if d, f := termCaps(env(c.env...)); d != c.depth || f != c.fine {
			t.Errorf("%v: depth %d fine %v, want %d %v", c.env, d, f, c.depth, c.fine)
		}
	}
}

func TestColor256(t *testing.T) {
	for c, want := range map[uint32]int{0x000000: 16, 0xffffff: 231, 0xff0000: 196, 0x808080: 244, 0x5fafd7: 74} {
		if got := color256(c); got != want {
			t.Errorf("color256(%06x) = %d, want %d", c, got, want)
		}
	}
}

func TestFineBar(t *testing.T) {
	for _, c := range []struct {
		pct, bw int
		want    string
	}{{0, 4, "░░░░"}, {1, 4, "▏░░░"}, {50, 4, "██░░"}, {56, 4, "██▎░"}, {100, 4, "████"}} {
		if got := term.FineBar(c.pct, c.bw); got != c.want {
			t.Errorf("fineBar(%d, %d) = %q, want %q", c.pct, c.bw, got, c.want)
		}
		if n := len([]rune(term.FineBar(c.pct, c.bw))); n != c.bw {
			t.Errorf("fineBar(%d, %d) is %d cells", c.pct, c.bw, n)
		}
	}
	for _, c := range [][2]int{{-5, 4}, {140, 4}, {50, 0}, {50, -1}, {-1 << 40, 3}} {
		if n := len([]rune(term.FineBar(c[0], c[1]))); n != max(c[1], 0) {
			t.Errorf("fineBar(%d, %d) is %d cells", c[0], c[1], n)
		}
	}
	if got := app.UsageBarW(56, 4); got != "██░░" {
		t.Errorf("the command line bar changed: %q", got)
	}
}

func TestBrailleGraph(t *testing.T) {
	if got := brailleGraph([]int{0, 100}, 2); got != "\u2800\u28f8" {
		t.Errorf("graph = %q", got)
	}
	if n := len([]rune(brailleGraph(make([]int, 100), 15))); n != 15 {
		t.Errorf("graph is %d cells", n)
	}
	var h []int
	for i := 0; i < 100; i++ {
		h = pushHistory(h, i*3)
	}
	if len(h) != historyLen || h[len(h)-1] != 100 {
		t.Errorf("history: %d readings, last %d", len(h), h[len(h)-1])
	}
}

func TestMouseKeys(t *testing.T) {
	keys := parseKeys([]byte("\033[<64;10;5M\033[<65;10;5M\033[<0;7;9M\033[<0;7;9mx"))
	want := []dashKey{{code: keyWheelUp, x: 10, y: 5}, {code: keyWheelDown, x: 10, y: 5}, {code: keyClick, x: 7, y: 9}, {code: keyRune, r: 'x'}}
	if len(keys) != len(want) {
		t.Fatalf("keys = %+v", keys)
	}
	for i := range want {
		if keys[i] != want[i] {
			t.Errorf("key %d = %+v, want %+v", i, keys[i], want[i])
		}
	}
	// The old form: ESC [ M and three bytes, never read as typed characters.
	if keys := parseKeys([]byte{0x1b, '[', 'M', 32 + 64, 33, 33, 'q'}); len(keys) != 2 || keys[0].code != keyWheelUp || keys[1].r != 'q' {
		t.Errorf("old form: %+v", keys)
	}
}

func TestPendingInput(t *testing.T) {
	for _, c := range []struct {
		in   string
		full bool
		want int
	}{
		{"\033", false, 0},        // the Esc key
		{"ab\033[<0;1", false, 6}, // a report cut in two
		{"\033[<0;1;1M", false, 0},
		{"\033[A", false, 0},
		{"x\033[", true, 2},
		{"x\033[", false, 0},
		{"\033[M a", false, 5},
		{"\033[M ab", false, 0},
	} {
		if got := pendingInput([]byte(c.in), c.full); got != c.want {
			t.Errorf("pendingInput(%q, %v) = %d, want %d", c.in, c.full, got, c.want)
		}
	}
}

func TestFrameWritesOnlyChangedRows(t *testing.T) {
	a := []string{"one", "two", "three"}
	first := frameWith(a, nil, "", caretPos{}, caretPos{})
	if !strings.HasPrefix(first, syncBegin+"\033[H") || !strings.HasSuffix(first, "\033[J"+syncEnd) || !strings.Contains(first, "two") {
		t.Errorf("first frame: %q", first)
	}
	b := []string{"one", "TWO", "three"}
	if got, want := frameWith(b, a, "B", caretPos{}, caretPos{}), syncBegin+"\033[2;1HBTWO\033[K"+syncEnd; got != want {
		t.Errorf("frame = %q, want %q", got, want)
	}
	if got := frameWith(a, a, "", caretPos{}, caretPos{}); got != syncBegin+syncEnd {
		t.Errorf("unchanged frame: %q", got)
	}
}

func TestMouseSelectsRowsAndTabs(t *testing.T) {
	m := &dashModel{w: 100, h: 20}
	m.mode = modeList
	if g := m.tabAt(2); g != 0 {
		t.Errorf("tabAt(2) = %d", g)
	}
	segs, _ := m.tabSegs()
	x := 0
	for _, sg := range segs[:4] { // up to and including the second tab
		x += len([]rune(sg.s))
	}
	if g := m.tabAt(x - 2); g != 1 {
		t.Errorf("tabAt(%d) = %d, want 1", x-2, g)
	}
	lines := []string{"h", "tabs", "ctx", " NAME", " ───", " a", stRev + " b" + term.AnsiOff, " c", "", "status", "keys"}
	if sel, top, bottom := selectionBlock(lines); sel != 6 || top != 5 || bottom != 7 {
		t.Errorf("selectionBlock = %d %d %d", sel, top, bottom)
	}
	if sel, _, _ := selectionBlock([]string{"h", "tabs", "ctx", " text", "", "status", "keys"}); sel != -1 {
		t.Errorf("a screen without a bar has selection %d", sel)
	}
}

// A paste cut over several reads is one paste; a line break never submits;
// a single line goes in without Enter; lists and typed confirmations take
// no pasted keys.
func TestPasteIsTextNotKeys(t *testing.T) {
	m := testModel()
	var done []string
	ask := func() {
		m.askText("Label:", modeList, func(s string) *app.DashAction { done = append(done, s); return nil })
	}
	ask()
	// The read loop holds a start mark cut in two (see pendingInput); the
	// end mark can be cut anywhere.
	for _, part := range []string{"\033[200~na", "me\n\033[2", "01~"} {
		m.inputBatch([]byte(part), func(app.DashAction) {})
	}
	if len(done) != 0 || string(m.text.buf) != "name" {
		t.Fatalf("fragmented paste: %v %q", done, string(m.text.buf))
	}
	m.inputBatch([]byte("\r"), func(app.DashAction) {})
	if strings.Join(done, ",") != "name" {
		t.Fatalf("Enter: %v", done)
	}
	ask()
	m.inputBatch([]byte("\033[200~a\nb\033[201~x"), func(app.DashAction) {})
	if string(m.text.buf) != "x" || !strings.Contains(m.status, "Paste one line only") {
		t.Fatalf("two lines: %q %q", string(m.text.buf), m.status)
	}
	// On the list, pasted text is not keys: "q" or "d" never act.
	m.mode = modeList
	m.inputBatch([]byte("\033[200~qd\r\033[201~"), func(a app.DashAction) { t.Errorf("acted: %s", a.Req.Op) })
	if m.quit || m.mode != modeList {
		t.Fatalf("list: quit %v mode %v", m.quit, m.mode)
	}
	if pendingInput([]byte("ab\033[20"), false) != 4 {
		t.Error("a paste mark cut in two is not kept for the next read")
	}
}

func TestPasteNeedsEnter(t *testing.T) {
	m := testModel()
	var done string
	m.askText("Label:", modeList, func(s string) *app.DashAction { done = s; return nil })
	m.inputBatch([]byte("\033[200~first\nsecond\033[201~"), func(a app.DashAction) { t.Errorf("unexpected action %s", a.Req.Op) })
	if done != "" {
		t.Errorf("paste submitted %q without explicit Enter", done)
	}
}
