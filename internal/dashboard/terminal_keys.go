package dashboard

import (
	"strconv"
	"strings"
	"unicode/utf8"

	"scuro/internal/screen"
)

// What the person types into the terminal of Live View. Their terminal sends
// it in its own way, which can differ from what a program in the VM asked for,
// so it is read as keys and sent again as the screen package does it.

// terminalInput is the next part of what was typed: text, a key, or what the
// dashboard itself acts on (the mouse and Ctrl-]). All are empty for a
// sequence that is no key.
type terminalInput struct {
	text string
	key  screen.Key
	own  dashKey
}

// nextTerminalInput reads the first part of b and its length in bytes.
func nextTerminalInput(b []byte) (terminalInput, int) {
	c := b[0]
	switch {
	case c == 0x1d:
		return terminalInput{own: dashKey{code: keySwitch}}, 1
	case c == 0x1b && len(b) == 1:
		return terminalInput{key: screen.Key{Name: "Escape"}}, 1
	case c == 0x1b && (b[1] == '[' || b[1] == 'O') && len(b) > 2:
		seq, n := controlSequence(b)
		if k, ok, size := mouseReport(b, seq, n); ok {
			return terminalInput{own: k}, size
		}
		if seq == "[" && len(b) > 3 { // F1 to F5 of the Linux console
			return terminalInput{key: functionKey(int(b[3]-'A') + 1)}, 4
		}
		return terminalInput{key: sequenceKey(seq)}, n
	case c == 0x1b && b[1] == 0x1d:
		return terminalInput{key: screen.Key{Name: "Escape"}}, 1
	case c == 0x1b: // Alt with a key, or Esc and a key typed after it: the same bytes
		in, n := nextTerminalInput(b[1:])
		if in.text != "" {
			r, size := utf8.DecodeRuneInString(in.text)
			in, n = terminalInput{key: screen.Key{Name: string(r)}}, size
		}
		in.key.Alt = true
		return in, 1 + n
	case c == '\r':
		return terminalInput{key: screen.Key{Name: "Enter"}}, 1
	case c == '\t':
		return terminalInput{key: screen.Key{Name: "Tab"}}, 1
	case c == 0x7f:
		return terminalInput{key: screen.Key{Name: "Backspace"}}, 1
	case c == 0x08:
		return terminalInput{key: screen.Key{Name: "Backspace", Ctrl: true}}, 1
	case c == 0:
		return terminalInput{key: screen.Key{Name: " ", Ctrl: true}}, 1
	case c < 0x1b:
		return terminalInput{key: screen.Key{Name: string(rune('a' + c - 1)), Ctrl: true}}, 1
	case c < 0x20:
		return terminalInput{key: screen.Key{Name: string(rune('@' + c)), Ctrl: true}}, 1
	}
	n := 0
	for n < len(b) && b[n] >= 0x20 && b[n] != 0x7f {
		n++
	}
	return terminalInput{text: string(b[:n])}, n
}

// sequenceKey is the key of a control sequence, such as 1;5A for Ctrl-Up.
func sequenceKey(seq string) screen.Key {
	if seq == "" {
		return screen.Key{}
	}
	last, k := seq[len(seq)-1], screen.Key{}
	number, mod, _ := strings.Cut(seq[:len(seq)-1], ";")
	if last == '~' {
		k = numberedKey(number)
	} else {
		k.Name = map[byte]string{
			'A': "ArrowUp", 'B': "ArrowDown", 'C': "ArrowRight", 'D': "ArrowLeft", 'H': "Home", 'F': "End",
			'P': "F1", 'Q': "F2", 'R': "F3", 'S': "F4", 'M': "Enter", 'Z': "Tab",
		}[last]
		k.Shift = last == 'Z'
	}
	if n, err := strconv.Atoi(mod); err == nil && n > 1 {
		k.Shift, k.Alt, k.Ctrl = (n-1)&1 != 0, (n-1)&2 != 0, (n-1)&4 != 0
	}
	return k
}

func numberedKey(number string) screen.Key {
	n, _ := strconv.Atoi(number)
	name := map[int]string{1: "Home", 2: "Insert", 3: "Delete", 4: "End", 5: "PageUp", 6: "PageDown", 7: "Home", 8: "End"}[n]
	switch {
	case name != "":
		return screen.Key{Name: name}
	case n >= 11 && n <= 15:
		return functionKey(n - 10)
	case n >= 17 && n <= 21:
		return functionKey(n - 11)
	case n == 23 || n == 24:
		return functionKey(n - 12)
	}
	return screen.Key{}
}

func functionKey(n int) screen.Key {
	if n < 1 || n > 12 {
		return screen.Key{}
	}
	return screen.Key{Name: "F" + strconv.Itoa(n)}
}
