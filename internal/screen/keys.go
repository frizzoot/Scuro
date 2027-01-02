package screen

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

// Key is a key of the user. Name is one character, or a name as in the key
// events of a browser, such as Enter or ArrowUp.
type Key struct {
	Name             string
	Ctrl, Alt, Shift bool
}

// cursorKeys and numberedKeys have a code that says which modifiers the user
// holds. The cursor keys send another code if the program asks for it.
var (
	cursorKeys = map[string]byte{
		"ArrowUp": 'A', "ArrowDown": 'B', "ArrowRight": 'C', "ArrowLeft": 'D', "Home": 'H', "End": 'F',
		"F1": 'P', "F2": 'Q', "F3": 'R', "F4": 'S',
	}
	numberedKeys = map[string]int{
		"Insert": 2, "Delete": 3, "PageUp": 5, "PageDown": 6, "F5": 15, "F6": 17, "F7": 18, "F8": 19,
		"F9": 20, "F10": 21, "F11": 23, "F12": 24,
	}
)

// Key is what the terminal sends to the program for a key, as xterm does. It is
// empty for a key that sends nothing, such as Shift.
func (s *Screen) Key(k Key) []byte {
	mod := 1
	for i, on := range []bool{k.Shift, k.Alt, k.Ctrl} {
		if on {
			mod += 1 << i
		}
	}
	if b, ok := cursorKeys[k.Name]; ok {
		switch {
		case mod > 1:
			return []byte("\x1b[1;" + strconv.Itoa(mod) + string(b))
		case s.appKeys || k.Name[0] == 'F':
			return []byte{0x1b, 'O', b}
		}
		return []byte{0x1b, '[', b}
	}
	if n, ok := numberedKeys[k.Name]; ok {
		out := "\x1b[" + strconv.Itoa(n)
		if mod > 1 {
			out += ";" + strconv.Itoa(mod)
		}
		return []byte(out + "~")
	}
	var out string
	switch k.Name {
	case "Enter":
		out = "\r"
	case "Tab":
		if out = "\t"; k.Shift {
			return []byte("\x1b[Z")
		}
	case "Escape":
		out = "\x1b"
	case "Backspace":
		if out = "\x7f"; k.Ctrl {
			out = "\b"
		}
	default:
		r, n := utf8.DecodeRuneInString(k.Name)
		if n == 0 || n != len(k.Name) || r == utf8.RuneError || !shown(r) {
			return nil
		}
		if out = k.Name; k.Ctrl {
			c, ok := controlKey(r)
			if !ok {
				return nil
			}
			out = string(rune(c))
		}
	}
	if k.Alt {
		out = "\x1b" + out
	}
	return []byte(out)
}

// controlKey is the control character of Ctrl with a character.
func controlKey(r rune) (byte, bool) {
	switch {
	case r >= 'a' && r <= 'z' || r >= '@' && r <= '_':
		return byte(r) & 0x1f, true
	case r == ' ' || r == '2' || r == '`':
		return 0, true
	case r >= '3' && r <= '7':
		return byte(r-'3') + 0x1b, true
	case r == '/' || r == '-':
		return 0x1f, true
	case r == '8' || r == '?':
		return 0x7f, true
	}
	return 0, false
}

// Typed is what the terminal sends for text from the keyboard or from an input
// method. It has no control characters, because those are keys.
func Typed(text string) []byte {
	return []byte(strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !shown(r) {
			return -1
		}
		return r
	}, text))
}

// Paste is what the terminal sends for text from the clipboard. Only tabs and
// the ends of lines stay of its control characters. A program that asks for it
// learns that the text is not typed.
func (s *Screen) Paste(text string) []byte {
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\r"), "\n", "\r")
	text = strings.Map(func(r rune) rune {
		if r != '\t' && r != '\r' && !shown(r) {
			return -1
		}
		return r
	}, text)
	if s.paste && text != "" {
		text = "\x1b[200~" + text + "\x1b[201~"
	}
	return []byte(text)
}

// Lines is the number of lines that a paste of text would enter. More than one
// can run a command before the user reads it.
func Lines(text string) int {
	return strings.Count(strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n"), "\n") + 1
}
