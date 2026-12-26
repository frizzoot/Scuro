package cli

import (
	"io"
)

// consoleFilter is an io.Writer that passes what a guest prints to the terminal
// but removes what could act on the terminal or the host: clipboard writes
// (OSC 52), title changes, device and window reports that the terminal answers
// by typing back, and every other control or escape sequence that is not plain
// text, a cursor or erase command, or a colour. Sequences may be split across
// writes; the state is kept between them.
type consoleFilter struct {
	w     io.Writer
	state fstate
	seq   []byte // the CSI sequence being read, after "ESC ["
	skip  int    // bytes of a string sequence dropped so far
	utf   int    // continuation bytes still due in a UTF-8 character
	c2    bool   // the last byte was 0xC2, which makes 0x80-0x9F a C1 control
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

func newConsoleFilter(w io.Writer) *consoleFilter { return &consoleFilter{w: w} }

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
			f.state = fEscInt
		case b == 0x1b:
			// stay: a new escape starts
		default:
			f.state = fText // a two-byte escape such as ESC c: dropped
		}
		return out
	case fEscInt:
		if b < 0x20 || b > 0x2f {
			f.state = fText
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
			if csiAllowed(f.seq, b) {
				out = append(out, 0x1b, '[')
				out = append(out, f.seq...)
				out = append(out, b)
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

// csiAllowed says whether the CSI sequence with parameters seq and final byte
// fin is safe to show: colours and text attributes, cursor movement, erasing,
// line and character editing, scrolling, and the few modes a shell prompt uses
// (cursor visibility, line wrap, bracketed paste, alternate screen).
func csiAllowed(seq []byte, fin byte) bool {
	private := len(seq) > 0 && (seq[0] == '?')
	for i, c := range seq {
		switch {
		case c >= '0' && c <= '9', c == ';':
		case c == ':' && fin == 'm':
		case c == '?' && i == 0 && (fin == 'h' || fin == 'l'):
		default:
			return false // intermediates and other private markers (>, <, =, space, ...)
		}
	}
	switch fin {
	case 'm', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'f', 'd', 'J', 'K', 'L', 'M', 'P', '@', 'X', 'S', 'T', 's', 'u':
		return !private
	case 'h', 'l':
		switch string(seq) {
		case "?7", "?25", "?47", "?1047", "?1049", "?2004", "4":
			return true
		}
	}
	return false
}
