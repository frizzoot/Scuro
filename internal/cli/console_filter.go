package cli

import (
	"io"
	"strings"
)

// consoleFilter is an io.Writer that passes what a guest prints to the terminal
// but removes what could act on the terminal or the host: clipboard writes
// (OSC 52), title changes, device and window reports that the terminal answers
// by typing back, and every other control or escape sequence that is not plain
// text, a colour, or one that full-screen programs draw with. Sequences may be
// split across writes; the state is kept between them.
type consoleFilter struct {
	w     io.Writer
	state fstate
	seq   []byte          // the CSI sequence being read, after "ESC ["
	skip  int             // bytes of a string sequence dropped so far
	utf   int             // continuation bytes still due in a UTF-8 character
	c2    bool            // the last byte was 0xC2, which makes 0x80-0x9F a C1 control
	set   map[string]bool // what the guest set and did not set back: a key of undoSequences
}

// undoSequences puts back what stays set in the terminal when a program ends
// without doing it, such as one that was killed. They are sent in this order.
var undoSequences = []struct{ set, undo string }{
	{"?1049", "\x1b[?1049l"}, {"?1047", "\x1b[?1047l"}, {"?47", "\x1b[?47l"}, // the second screen
	{"r", "\x1b7\x1b[r\x1b8"}, // the lines that scroll; this moves the cursor, so keep its place
	{"(", "\x1b(B"}, {")", "\x1b)B"}, {"=", "\x1b>"},
	{"?1", "\x1b[?1l"}, {"?7", "\x1b[?7h"}, {"?25", "\x1b[?25h"}, {"?2004", "\x1b[?2004l"}, {"4", "\x1b[4l"},
	{"m", "\x1b[0m"},
}

// restoreTerminal undoes what the output of a guest changed in the terminal behind
// w, if a console filter wrote it.
func restoreTerminal(w io.Writer) {
	if f, ok := w.(*consoleFilter); ok {
		f.restore()
	}
}

// restore puts the terminal back as it was before the guest's output.
func (f *consoleFilter) restore() {
	var b strings.Builder
	for _, s := range undoSequences {
		if f.set[s.set] {
			b.WriteString(s.undo)
		}
	}
	clear(f.set)
	if b.Len() > 0 {
		io.WriteString(f.w, b.String())
	}
}

type fstate uint8

const (
	fText   fstate = iota
	fEsc           // after ESC
	fEscInt        // ESC with intermediate bytes, up to a final byte
	fCSI           // inside CSI
	fString        // OSC, DCS, SOS, PM or APC: dropped up to BEL or ST
	fStrEsc        // ESC inside a string, maybe the ST
)

const (
	maxCSI    = 64   // longer sequences are dropped
	maxString = 8192 // a string sequence that never ends is cut here
)

func newConsoleFilter(w io.Writer) *consoleFilter {
	return &consoleFilter{w: w, set: map[string]bool{}}
}

func (f *consoleFilter) Write(p []byte) (int, error) {
	out := make([]byte, 0, len(p))
	for _, b := range p {
		out = f.step(out, b)
	}
	if len(out) > 0 {
		if _, err := f.w.Write(out); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (f *consoleFilter) step(out []byte, b byte) []byte {
	switch f.state {
	case fEsc:
		switch {
		case b == '[':
			f.state, f.seq = fCSI, f.seq[:0]
		case b == ']' || b == 'P' || b == 'X' || b == '^' || b == '_':
			f.state, f.skip = fString, 0
		case b >= 0x20 && b <= 0x2f:
			f.state, f.seq = fEscInt, append(f.seq[:0], b)
		case b == 0x1b:
			// stay: a new escape starts
		default:
			f.state = fText
			switch b {
			case '=', '>': // the keys of the keypad
				f.set["="] = b == '='
				fallthrough
			case '7', '8', 'D', 'E', 'M': // keep and restore the cursor, move it by a line
				out = append(out, 0x1b, b)
			}
		}
		return out
	case fEscInt:
		if b >= 0x20 && b <= 0x2f {
			f.seq = f.seq[:0] // no sequence with two of them is allowed
			return out
		}
		f.state = fText
		// Two character sets, ASCII and line drawing.
		if set := string(f.seq); (set == "(" || set == ")") && (b == '0' || b == 'B') {
			f.set[set] = b == '0'
			out = append(out, 0x1b, set[0], b)
		}
		return out
	case fCSI:
		switch {
		case b == 0x1b:
			f.state = fEsc
		case b == 0x18 || b == 0x1a: // CAN, SUB cancel
			f.state = fText
		case b >= 0x20 && b <= 0x3f:
			if f.seq = append(f.seq, b); len(f.seq) > maxCSI {
				f.state = fText
			}
		case b >= 0x40 && b <= 0x7e:
			f.state = fText
			if b == 'h' || b == 'l' {
				return f.modes(out, b)
			}
			if csiAllowed(f.seq, b) {
				out = append(out, 0x1b, '[')
				out = append(out, f.seq...)
				out = append(out, b)
				switch seq := string(f.seq); b {
				case 'r':
					f.set["r"] = seq != ""
				case 'm':
					f.set["m"] = seq != "" && seq != "0"
				}
			}
		default:
			f.state = fText
		}
		return out
	case fString:
		switch {
		case b == 0x07 || b == 0x18 || b == 0x1a:
			f.state = fText
		case b == 0x1b:
			f.state = fStrEsc
		default:
			if f.skip++; f.skip > maxString {
				f.state = fText
			}
		}
		return out
	case fStrEsc:
		if b == '\\' {
			f.state = fText
			return out
		}
		// Any other byte: the escape ended the string and starts a sequence of
		// its own, as in a terminal.
		f.state = fEsc
		return f.step(out, b)
	}
	// Plain text.
	if f.utf > 0 {
		if b&0xc0 == 0x80 {
			f.utf--
			if f.c2 {
				f.c2 = false
				if b < 0xa0 { // U+0080-U+009F are C1 controls
					return out
				}
				out = append(out, 0xc2)
			}
			return append(out, b)
		}
		f.utf, f.c2 = 0, false
	}
	switch {
	case b == 0x1b:
		f.state = fEsc
	case b == '\n' || b == '\r' || b == '\t' || b == 0x08 || b == 0x07 || (b >= 0x20 && b < 0x7f):
		out = append(out, b)
	case b >= 0xc2 && b <= 0xdf:
		f.utf, f.c2 = 1, b == 0xc2 // 0xC2 is held back until the next byte shows whether it is a C1 control
		if !f.c2 {
			out = append(out, b)
		}
	case b >= 0xe0 && b <= 0xef:
		f.utf = 2
		out = append(out, b)
	case b >= 0xf0 && b <= 0xf4:
		f.utf = 3
		out = append(out, b)
	}
	return out // other controls, DEL and stray 8-bit bytes (including raw C1) are dropped
}

// consoleModes are the modes of a shell prompt and of full-screen programs that a
// guest can change: cursor keys, line wrap, a hidden cursor, the second screen,
// bracketed paste and inserting. The value is whether the mode is normally on, and
// each has its place in undoSequences. Among the others are the ones for the mouse
// and the focus, which make the terminal type, and the blinking cursor (?12): how
// the user has set it is not known, so it could not be put back.
var consoleModes = map[string]bool{
	"?1": false, "?7": true, "?25": true, "?47": false, "?1047": false, "?1049": false, "?2004": false, "4": false,
}

// modes passes on the allowed ones of the modes in f.seq. Programs set several at
// once, such as "?12;25h" for a cursor that is easy to see.
func (f *consoleFilter) modes(out []byte, fin byte) []byte {
	list, private := strings.CutPrefix(string(f.seq), "?")
	mark := ""
	if private {
		mark = "?"
	}
	var keep []string
	for _, m := range strings.Split(list, ";") {
		if on, ok := consoleModes[mark+m]; ok {
			keep = append(keep, m)
			f.set[mark+m] = (fin == 'h') != on
		}
	}
	if len(keep) > 0 {
		out = append(out, "\x1b["+mark+strings.Join(keep, ";")...)
		out = append(out, fin)
	}
	return out
}

// csiAllowed says whether the CSI sequence with parameters seq and final byte
// fin is safe to show: colours and text attributes, cursor movement, erasing,
// line and character editing, scrolling and repeating a character. See
// consoleModes for the modes.
func csiAllowed(seq []byte, fin byte) bool {
	for _, c := range seq {
		switch {
		case c >= '0' && c <= '9', c == ';':
		case c == ':' && fin == 'm':
		default:
			return false // intermediates and other private markers (>, <, =, space, ...)
		}
	}
	switch fin {
	case 'm', 'A', 'B', 'C', 'D', 'E', 'F', 'G', '`', 'a', 'e', 'I', 'Z', 'H', 'f', 'd', 'J', 'K', 'L', 'M', 'P', '@', 'X', 'S', 'T', 'r', 'b', 's', 'u':
		return true
	}
	return false
}
