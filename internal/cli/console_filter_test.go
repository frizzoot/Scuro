package cli

import (
	"bytes"
	"testing"
)

func TestConsoleFilter(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"text", "login: \r\nok\t\x08\x07", "login: \r\nok\t\x08\x07"},
		{"utf8", "héllo ✓", "héllo ✓"},
		{"colour", "\x1b[1;31mred\x1b[0m", "\x1b[1;31mred\x1b[0m"},
		{"cursor", "\x1b[2K\x1b[10;5H\x1b[?25h\x1b[?2004h", "\x1b[2K\x1b[10;5H\x1b[?25h\x1b[?2004h"},
		{"clipboard bel", "a\x1b]52;c;aGk=\x07b", "ab"},
		{"clipboard st", "a\x1b]52;c;aGk=\x1b\\b", "ab"},
		{"title", "a\x1b]0;evil\x07b\x1b]2;x\x1b\\c", "abc"},
		{"title, two escapes", "a\x1b]0;x\x1b\x1b\\b", "ab"},
		{"title ended by a colour", "a\x1b]0;x\x1b[1mb", "a\x1b[1mb"},
		{"title ended by a clipboard write", "a\x1b]0;x\x1b]52;c;aGk=\x07b", "ab"},
		{"dcs apc pm", "a\x1bPq1\x1b\\b\x1b_x\x07c\x1b^y\x1b\\d", "abcd"},
		{"reports", "a\x1b[c\x1b[>c\x1b[6n\x1b[5n\x1b[21t\x1b[?1000h\x1b[?9hb", "ab"},
		{"answerback", "a\x05b\x0e\x0f\x00\x7fc", "abc"},
		{"c1 raw", "a\x9b31mb\x9d0;x\x07c", "a31mb0;x\x07c"},
		{"c1 utf8", "a\u009b31mb", "a31mb"},
		{"esc other", "a\x1bcb\x1b(Ac\x1b#8d\x1b (Be\x1bHf", "abcdef"},
		{"full screen", "\x1b(0q\x1b(B\x1bM\x1b7\x1b8\x1b=\x1b>\x1b[2;23r\x1b[?1h-\x1b[9b", "\x1b(0q\x1b(B\x1bM\x1b7\x1b8\x1b=\x1b>\x1b[2;23r\x1b[?1h-\x1b[9b"},
		{"several modes", "a\x1b[?12;25hb\x1b[?12lc\x1b[?12hd\x1b[?1000;1006he\x1b[?1049;25l\x1b[4;20h", "a\x1b[?25hbcde\x1b[?1049;25l\x1b[4h"},
		{"mouse and focus", "a\x1b[?1000hb\x1b[?1006;1000hc\x1b[?1004hd\x1b[>4;2me", "abcde"},
		{"cancel", "a\x1b[3\x18b", "ab"},
		{"esc restarts", "a\x1b[\x1b[1mb", "a\x1b[1mb"},
	}
	for _, c := range cases {
		var out bytes.Buffer
		f := newConsoleFilter(&out)
		if n, err := f.Write([]byte(c.in)); err != nil || n != len(c.in) {
			t.Fatalf("%s: n=%d err=%v", c.name, n, err)
		}
		if out.String() != c.want {
			t.Errorf("%s: got %q want %q", c.name, out.String(), c.want)
		}
	}
}

// A sequence split over many writes is filtered the same way.
func TestConsoleFilterSplit(t *testing.T) {
	in := "a\x1b]52;c;aGk=\x07b\x1b[31mc\x1b[6nd\u009be"
	var out bytes.Buffer
	f := newConsoleFilter(&out)
	for i := 0; i < len(in); i++ {
		f.Write([]byte{in[i]})
	}
	if want := "ab\x1b[31mcde"; out.String() != want {
		t.Fatalf("got %q want %q", out.String(), want)
	}
}

func TestConsoleFilterUnterminated(t *testing.T) {
	var out bytes.Buffer
	f := newConsoleFilter(&out)
	f.Write([]byte("\x1b]0;" + string(bytes.Repeat([]byte("x"), maxString+10))))
	f.Write([]byte("shown"))
	if out.String() == "" || out.String()[len(out.String())-5:] != "shown" {
		t.Fatalf("output must resume: %q", out.String())
	}
}

// Every mode that a guest can change has a way back.
func TestConsoleModesAreRestored(t *testing.T) {
	undo := map[string]string{}
	for _, s := range undoSequences {
		undo[s.set] = s.undo
	}
	for mode, on := range consoleModes {
		change, back := "l", "h"
		if !on {
			change, back = back, change
		}
		var out bytes.Buffer
		f := newConsoleFilter(&out)
		f.Write([]byte("\x1b[" + mode + change))
		out.Reset()
		f.restore()
		if want := "\x1b[" + mode + back; out.String() != want || undo[mode] != want {
			t.Errorf("after the mode %s%s: %q, want %q", mode, change, out.String(), want)
		}
	}
}

// A program that is killed leaves its settings in the terminal.
func TestConsoleFilterRestore(t *testing.T) {
	for in, want := range map[string]string{
		"text\r\n": "",
		"\x1b[1mbold\x1b[0m \x1b[?25l\x1b[?25h\x1b[?7l\x1b[?7h\x1b[2;9r\x1b[r\x1b(0\x1b(B": "",
		"\x1b[?1049h\x1b[?1h\x1b=\x1b[2;23r\x1b[?25l\x1b[31m":                              "\x1b[?1049l\x1b7\x1b[r\x1b8\x1b>\x1b[?1l\x1b[?25h\x1b[0m",
		"\x1b(0\x1b)0\x1b[?7l\x1b[?2004h\x1b[4h":                                           "\x1b(B\x1b)B\x1b[?7h\x1b[?2004l\x1b[4l",
	} {
		var out bytes.Buffer
		f := newConsoleFilter(&out)
		f.Write([]byte(in))
		out.Reset()
		f.restore()
		f.restore() // does nothing the second time
		if out.String() != want {
			t.Errorf("after %q: %q, want %q", in, out.String(), want)
		}
	}
}
