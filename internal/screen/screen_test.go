package screen

import (
	"fmt"
	"strings"
	"testing"
)

// show is the text of the screen without the spaces and the empty lines at the end.
func show(s *Screen) string {
	_, rows := s.Size()
	var out []string
	for y := range rows {
		out = append(out, strings.TrimRight(s.Line(y).Text(), " "))
	}
	return strings.TrimRight(strings.Join(out, "\n"), "\n")
}

// The results are those of xterm.js 6 with a screen of 10 by 4.
func TestOutput(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"lines", "one\r\ntwo\nthree", "one\ntwo\n   three"},
		{"wrap", "0123456789ab", "0123456789\nab"},
		{"no wrap at the exact width", "0123456789\r\nx", "0123456789\nx"},
		{"wrap is off", "\x1b[?7l0123456789ab", "012345678b"},
		{"overwrite", "abcdef\rX\x1b[3GY\bZ", "XbZdef"},
		{"backspace in a full line", "0123456789\bX", "01234567X9"},
		{"scroll", "1\r\n2\r\n3\r\n4\r\n5", "2\n3\n4\n5"},
		{"region", "1\r\n2\r\n3\r\n4\x1b[2;3r\x1b[3;1H\n5", "1\n3\n5\n4"},
		{"scroll a region down", "1\r\n2\r\n3\r\n4\x1b[2;3r\x1b[2;1H\x1bM0", "1\n0\n2\n4"},
		{"erase the rest", "abcdef\x1b[3G\x1b[K", "ab"},
		{"erasing keeps a full line", "0123456789\x1b[K", "0123456789"},
		{"erase the start", "abcdef\x1b[3G\x1b[1K", "   def"},
		{"erase above and below", "1\r\n2\r\n3\r\n4\x1b[2;1H\x1b[J", "1"},
		{"insert and delete characters", "abcdef\x1b[3G\x1b[2@\x1b[6G\x1b[P", "ab  cef"},
		{"insert and delete lines", "1\r\n2\r\n3\r\n4\x1b[2;1H\x1b[L\x1b[4;1H\x1b[M", "1\n\n2"},
		{"insert mode", "abc\r\x1b[4hXY\x1b[4lZ", "XYZbc"},
		{"erase characters", "abcdef\x1b[2G\x1b[3X", "a   ef"},
		{"repeat", "a\x1b[3bb", "aaaab"},
		{"repeat needs a character", "a\r\x1b[3bb", "b"},
		{"tab stops", "a\tb\x1b[Zc", "a       c"},
		{"place", "\x1b[2;3Hx\x1b[4dy\x1b[Ga", "\n  x\n\na  y"},
		{"origin", "\x1b[2;3r\x1b[?6h\x1b[Hx\x1b[9;1Hy", "\nx\ny"},
		{"save and restore", "ab\x1b7\x1b[3;3Hx\x1b8c", "abc\n\n  x"},
		{"line drawing", "\x1b(0lqk\x1b(B lqk", "┌─┐ lqk"},
		{"wide", "日本\x1b[2GX", " X本"},
		{"wide at the edge", "012345678日", "012345678\n日"},
		{"combining", "e\u0301x\u0301\u0301", "e\u0301x\u0301\u0301"},
		{"combining at the edge", "012345678e\u0301x", "012345678e\u0301\nx"},
		{"bad UTF-8", "a\xffb\xe6\x97c", "a\ufffdb\ufffdc"},
		{"split UTF-8", "\xe6\x97\xa5", "日"},
		{"marks that change the direction", "a\u202eb\u200fc\u2066d\ufeff\u00ad\u2028e", "abcde"},
		{"title, clipboard and other texts", "a\x1b]0;title\x07b\x1b]52;c;eHg=\x1b\\c\x1bPq#0\x1b\\d\x1b_x\x1b\\e", "abcde"},
		{"a text that an escape ends", "a\x1b]0;title\x1b[2Cb", "a  b"},
		{"unknown sequences", "a\x1b[?9999h\x1b[5t\x1b[1$zb\x1b%Gc", "abc"},
		{"control characters in a sequence", "a\x1b[\r2Cb", "a b"},
		{"cancelled sequence", "a\x1b[2\x18Cb", "aCb"},
		{"hidden text", "a\x1b[8mbc\x1b[28md", "a  d"},
		{"reset", "abc\x1b[31m\x1bcx", "x"},
		{"second screen", "abc\x1b[?1049h\x1b[Hxyz\x1b[?1049ld", "abcd"},
	} {
		for _, step := range []int{len(c.in), 1} { // whole, and in single bytes
			s := New(10, 4)
			for i := 0; i < len(c.in); i += step {
				s.Write([]byte(c.in[i:min(i+step, len(c.in))]))
			}
			if got := show(s); got != c.want {
				t.Errorf("%s: got %q, want %q", c.name, got, c.want)
			}
			check(t, s)
		}
	}
}

func TestStyles(t *testing.T) {
	s := New(40, 2)
	s.Write([]byte("a\x1b[1;31mb\x1b[38;5;200;48;2;1;2;3mc\x1b[0;4:3;38:2::4:5:6md\x1b[4:0;7me\x1b[95;103mf\x1b[39;49;27mg\x1b[38;2;1mh"))
	want := []Run{
		{"a", 1, Plain},
		{"b", 1, Style{1, Default, Bold}},
		{"c", 1, Style{200, RGB(1, 2, 3), Bold}},
		{"d", 1, Style{RGB(4, 5, 6), Default, Underline}},
		{"e", 1, Style{RGB(4, 5, 6), Default, Inverse}},
		{"f", 1, Style{13, 11, Inverse}},
		{"gh", 2, Plain},
	}
	if got := s.Line(0).Runs; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
	if r, g, b, ok := want[2].Style.BG.RGB(); !ok || r != 1 || g != 2 || b != 3 {
		t.Error("wrong parts of a color", r, g, b, ok)
	}
	if _, _, _, ok := Color(200).RGB(); ok {
		t.Error("a palette color has no parts")
	}

	// An empty line has a background, and a wide character has its own run.
	s.Write([]byte("\x1b[0;44m\r\n\x1b[2Kab日c\x1b[0m"))
	blue := Style{Default, 4, 0}
	want = []Run{{"ab", 2, blue}, {"日", 2, blue}, {"c" + strings.Repeat(" ", 35), 36, blue}}
	if got := s.Line(1).Runs; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
	if !s.Line(1).Equal(s.Line(1)) || s.Line(0).Equal(s.Line(1)) {
		t.Error("wrong comparison of lines")
	}
	s.Write([]byte("\x1b[?5h"))
	if got := s.Line(1).Runs[0].Style.Attr; got != Inverse {
		t.Error("the screen is not inverted", got)
	}
}

// What the program asks of the terminal gets an answer without text of the program.
func TestReplies(t *testing.T) {
	s := New(10, 4)
	s.Write([]byte("abc\x1b[5n\x1b[6n\x1b[c\x1b[>c\x1b[?2004h\x1b[?2004$p\x1b[?25$p\x1b[?77$p\x1b]10;?\x07\x1bP+q544e\x1b\\\x1b[21t"))
	want := "\x1b[0n\x1b[1;4R\x1b[?1;2c\x1b[>0;276;0c\x1b[?2004;1$y\x1b[?25;1$y\x1b[?77;0$y"
	if got := string(s.Replies()); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if len(s.Replies()) != 0 {
		t.Error("the same answer came twice")
	}
	s.Write([]byte(strings.Repeat("\x1b[6n", 10000)))
	if n := len(s.Replies()); n > 2048 {
		t.Error("answers that nobody reads take", n, "bytes")
	}
}

func TestHistory(t *testing.T) {
	s := New(10, 3)
	for i := range 6 {
		fmt.Fprintf(s, "%d\r\n", i)
	}
	if s.History() != 4 || s.Scrolled() != 4 || s.Line(-1).Text() != "3" || s.Line(-4).Text() != "0" || len(s.Line(-5).Runs) != 0 || len(s.Line(3).Runs) != 0 {
		t.Fatal(s.History(), s.Scrolled(), s.Line(-1), s.Line(-4))
	}
	// A full-screen program has no history, and the first screen keeps its own.
	s.Write([]byte("\x1b[?1049h1\n2\n3\n4\n5"))
	if s.History() != 0 || !s.Alternate() {
		t.Fatal(s.History())
	}
	s.Write([]byte("\x1b[?1049l\x1b[2;3r\x1b[3;1H\n\n")) // lines below the top do not go there
	if s.History() != 4 || s.Alternate() {
		t.Fatal(s.History())
	}
	s.Write([]byte("\x1b[r\x1b[1;1H\x1b[2M")) // nor do lines that the program removes
	if s.History() != 4 {
		t.Fatal(s.History())
	}
	s.Write([]byte("\x1b[3J"))
	if s.History() != 0 || s.Scrolled() != 4 {
		t.Fatal(s.History(), s.Scrolled())
	}

	s = New(10, 3)
	s.Write([]byte(strings.Repeat("x\n", maxHistory+100)))
	if s.History() != maxHistory || s.Scrolled() != maxHistory+98 {
		t.Error(s.History(), s.Scrolled())
	}
	s = New(MaxCols, 3)
	s.Write([]byte(strings.Repeat(strings.Repeat("x", MaxCols), 2000)))
	if s.historyCells > maxHistoryCells || s.History() < maxHistoryCells/MaxCols-1 {
		t.Error(s.History(), s.historyCells)
	}
	check(t, s)
}

func TestWraps(t *testing.T) {
	s := New(5, 4)
	s.Write([]byte("0123456\r\n01234\r\nab"))
	if !s.Line(0).Wraps || s.Line(1).Wraps || s.Line(2).Wraps {
		t.Error("wrong lines continue", s.Line(0), s.Line(1), s.Line(2))
	}
	s.Write([]byte("\x1b[1;1H\x1b[K"))
	if s.Line(0).Wraps {
		t.Error("an empty line continues")
	}
}

func TestResize(t *testing.T) {
	s := New(10, 4)
	s.Write([]byte("1\r\n2\r\n3\r\n4\r\n5\r\n6ab"))
	s.Resize(10, 2) // the lines above the cursor go to the history
	if show(s) != "5\n6ab" || s.History() != 4 || s.cur.y != 1 || s.cur.x != 3 {
		t.Fatalf("%q %d %+v", show(s), s.History(), s.cur)
	}
	s.Resize(10, 5)
	if show(s) != "2\n3\n4\n5\n6ab" || s.History() != 1 || s.cur.y != 4 {
		t.Fatalf("%q %d %+v", show(s), s.History(), s.cur)
	}
	s.Resize(2, 9)
	if show(s) != "1\n2\n3\n4\n5\n6a" || s.History() != 0 || s.cur.y != 5 || s.cur.x != 1 {
		t.Fatalf("%q %d %+v", show(s), s.History(), s.cur)
	}

	// Empty lines below the cursor go first.
	s = New(10, 6)
	s.Write([]byte("1\r\n2"))
	s.Resize(10, 3)
	if show(s) != "1\n2" || s.History() != 0 {
		t.Fatalf("%q %d", show(s), s.History())
	}
	// A wide character that the edge cuts goes.
	s.Write([]byte("\r\n日本語"))
	s.Resize(5, 3)
	if show(s) != "1\n2\n日本" {
		t.Fatalf("%q", show(s))
	}
	// The first screen gets its cursor back where its text is.
	s = New(10, 4)
	s.Write([]byte("1\r\n2\r\n3\r\n4\x1b[?1049h\x1b[2;2Hx"))
	s.Resize(8, 2)
	if show(s) != "\n x" {
		t.Fatalf("%q", show(s))
	}
	s.Write([]byte("\x1b[?1049l!"))
	if show(s) != "3\n4!" {
		t.Fatalf("%q", show(s))
	}
	check(t, s)

	s.Resize(0, -5)
	s.Write([]byte("日ab\n\tc\x1b[9;9H"))
	check(t, s)
	s.Resize(1<<20, 1<<20)
	if c, r := s.Size(); c != MaxCols || r != MaxRows {
		t.Error("no limit:", c, r)
	}
	check(t, s)
}

// check fails if the screen breaks one of its own rules.
func check(t *testing.T, s *Screen) {
	t.Helper()
	if s.cur.x < 0 || s.cur.x >= s.cols || s.cur.y < 0 || s.cur.y >= s.rows || s.top < 0 || s.top > s.bot || s.bot >= s.rows {
		t.Fatalf("cursor %d,%d region %d,%d size %d,%d", s.cur.x, s.cur.y, s.top, s.bot, s.cols, s.rows)
	}
	if len(s.history) > maxHistory || s.historyCells > maxHistoryCells {
		t.Fatal("the history has", len(s.history), "lines")
	}
	cells := 0
	for _, l := range s.history {
		cells += len(l.cells)
	}
	if cells != s.historyCells {
		t.Fatal("the history has", cells, "cells, not", s.historyCells)
	}
	for _, g := range []*grid{&s.main, &s.alt} {
		if len(g.lines) != s.rows {
			t.Fatal(len(g.lines), "lines for", s.rows)
		}
		for y, l := range g.lines {
			if len(l.cells) != s.cols {
				t.Fatal("line", y, "has", len(l.cells), "cells for", s.cols)
			}
			for x, c := range l.cells {
				if c.width == 2 && (x+1 == s.cols || l.cells[x+1].width != 0) || c.width == 0 && (x == 0 || l.cells[x-1].width != 2) {
					t.Fatalf("half a wide character at %d,%d", x, y)
				}
			}
		}
	}
	for y := -s.History(); y < s.rows; y++ {
		cols := 0
		for _, r := range s.Line(y).Runs {
			cols += r.Cols
			for _, c := range r.Text {
				if !shown(c) {
					t.Fatalf("line %d has the character %U", y, c)
				}
			}
		}
		if cols > s.cols {
			t.Fatal("line", y, "is", cols, "wide on", s.cols)
		}
	}
}

func FuzzScreen(f *testing.F) {
	for _, in := range []string{
		"a\x1b[1;31mb\x1b[38;5;200;48;2;1;2;3mc\x1b[0;4:3;38:2::4:5:6md", "\x1b[2;3r\x1b[?6h\x1b[H日\x1b[1@\x1b[P\x1b[L\x1b[M",
		"\x1b[?1049h\x1b[4h日本\b\x1b[X\x1b[?1049l\x1b[!p", "e\u0301\x1b[99999999;9Hx\x1b[9b\x1bc", "\x1b]0;x\x1b\\\x1bPq\x07\x1b(0abc\x0e\x0f\x1b#8",
		"\xff日\n\n\n\n\x1b[3J\x1b[2S\x1b[2T\x1b[I\x1b[Z\x1bH\x1b[g\x1b[3g", "\x00\x05\x02ab\x00\x50\x50",
	} {
		f.Add([]byte(in), uint16(7), uint16(3))
	}
	f.Fuzz(func(t *testing.T, in []byte, cols, rows uint16) {
		s := New(int(cols%40), int(rows%12))
		for len(in) > 0 {
			// A zero byte starts a new size, which a guest cannot send.
			if in[0] == 0 && len(in) > 2 {
				s.Resize(int(in[1]%40), int(in[2]%12))
				in = in[3:]
				continue
			}
			n := 1
			for n < len(in) && in[n] != 0 {
				n++
			}
			s.Write(in[:n])
			in = in[n:]
			s.Replies()
			check(t, s)
		}
	})
}
