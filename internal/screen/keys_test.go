package screen

import (
	"testing"
)

func TestKeys(t *testing.T) {
	s := New(10, 4)
	for _, c := range []struct {
		key  Key
		want string
	}{
		{Key{Name: "a"}, "a"}, {Key{Name: "é"}, "é"}, {Key{Name: "A", Shift: true}, "A"}, {Key{Name: "a", Alt: true}, "\x1ba"},
		{Key{Name: "c", Ctrl: true}, "\x03"}, {Key{Name: "C", Ctrl: true, Shift: true}, "\x03"}, {Key{Name: "[", Ctrl: true}, "\x1b"},
		{Key{Name: " ", Ctrl: true}, "\x00"}, {Key{Name: "\\", Ctrl: true}, "\x1c"}, {Key{Name: "_", Ctrl: true}, "\x1f"}, {Key{Name: "4", Ctrl: true}, "\x1c"},
		{Key{Name: "x", Ctrl: true, Alt: true}, "\x1b\x18"}, {Key{Name: "é", Ctrl: true}, ""}, {Key{Name: "1", Ctrl: true}, ""},
		{Key{Name: "Enter"}, "\r"}, {Key{Name: "Enter", Alt: true}, "\x1b\r"}, {Key{Name: "Tab"}, "\t"}, {Key{Name: "Tab", Shift: true}, "\x1b[Z"},
		{Key{Name: "Backspace"}, "\x7f"}, {Key{Name: "Backspace", Ctrl: true}, "\b"}, {Key{Name: "Backspace", Alt: true}, "\x1b\x7f"}, {Key{Name: "Escape"}, "\x1b"},
		{Key{Name: "ArrowUp"}, "\x1b[A"}, {Key{Name: "ArrowLeft", Ctrl: true}, "\x1b[1;5D"}, {Key{Name: "End", Shift: true}, "\x1b[1;2F"},
		{Key{Name: "F1"}, "\x1bOP"}, {Key{Name: "F4", Alt: true}, "\x1b[1;3S"}, {Key{Name: "F5"}, "\x1b[15~"}, {Key{Name: "F12", Ctrl: true}, "\x1b[24;5~"},
		{Key{Name: "Delete"}, "\x1b[3~"}, {Key{Name: "PageDown", Shift: true}, "\x1b[6;2~"},
		{Key{Name: "Shift", Shift: true}, ""}, {Key{Name: ""}, ""}, {Key{Name: "\x1b"}, ""}, {Key{Name: "\n"}, ""}, {Key{Name: "\xff"}, ""}, {Key{Name: "Unidentified"}, ""},
	} {
		if got := string(s.Key(c.key)); got != c.want {
			t.Errorf("%+v: got %q, want %q", c.key, got, c.want)
		}
	}
	s.Write([]byte("\x1b[?1h"))
	if got := string(s.Key(Key{Name: "ArrowUp"})) + string(s.Key(Key{Name: "Home"})) + string(s.Key(Key{Name: "ArrowUp", Ctrl: true})); got != "\x1bOA\x1bOH\x1b[1;5A" {
		t.Errorf("application keys: %q", got)
	}
}

func TestPaste(t *testing.T) {
	s := New(10, 4)
	const text = "a\tb\r\nc\nd\x1b[201~e\x03\u202e\x00é"
	if got := string(s.Paste(text)); got != "a\tb\rc\rd[201~eé" {
		t.Errorf("%q", got)
	}
	s.Write([]byte("\x1b[?2004h"))
	if got := string(s.Paste(text)); got != "\x1b[200~a\tb\rc\rd[201~eé\x1b[201~" {
		t.Errorf("%q", got)
	}
	if got := string(s.Paste("")); got != "" {
		t.Errorf("%q", got)
	}
	if got := string(Typed("a\x1b\r\n\tb\x7f日")); got != "ab日" {
		t.Errorf("%q", got)
	}
	for text, want := range map[string]int{"": 1, "a": 1, "a\n": 2, "a\r\nb": 2, "a\rb\n\nc": 4} {
		if n := Lines(text); n != want {
			t.Errorf("%q has %d lines, not %d", text, n, want)
		}
	}
}
