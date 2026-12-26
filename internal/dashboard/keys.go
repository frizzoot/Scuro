package dashboard

import (
	"fmt"
	"unicode/utf8"
)

type dashKey struct {
	code int
	r    rune
	x, y int // keyClick: column and row, from 1
}

// parseKeys splits one read from the terminal into keys. Escape sequences
// arrive whole in one read; a lone ESC byte is the Esc key.
func parseKeys(b []byte) []dashKey {
	var keys []dashKey
	for i := 0; i < len(b); {
		c := b[i]
		switch {
		case c == 0x1b:
			if i+1 < len(b) && (b[i+1] == '[' || b[i+1] == 'O') {
				j := i + 2
				for j < len(b) && !(b[j] >= 0x40 && b[j] <= 0x7e) {
					j++
				}
				if j >= len(b) {
					return keys
				}
				seq := string(b[i+2 : j+1])
				i = j + 1
				if seq == "M" {
					// A mouse report in the old form: three bytes follow.
					if i+3 > len(b) {
						return keys
					}
					if k, ok := mouseEvent(int(b[i])-32, int(b[i+1])-32, int(b[i+2])-32, true); ok {
						keys = append(keys, k)
					}
					i += 3
					continue
				}
				if seq[0] == '<' {
					var btn, x, y int
					if n, _ := fmt.Sscanf(seq[1:len(seq)-1], "%d;%d;%d", &btn, &x, &y); n == 3 {
						if k, ok := mouseEvent(btn, x, y, seq[len(seq)-1] == 'M'); ok {
							keys = append(keys, k)
						}
					}
					continue
				}
				if last := seq[len(seq)-1]; last >= 'A' && last <= 'H' {
					seq = string(last) // arrows and Home/End with modifiers: ESC[1;5A
				}
				switch seq {
				case "Z":
					keys = append(keys, dashKey{code: keyBackTab})
				case "A":
					keys = append(keys, dashKey{code: keyUp})
				case "B":
					keys = append(keys, dashKey{code: keyDown})
				case "C":
					keys = append(keys, dashKey{code: keyRight})
				case "D":
					keys = append(keys, dashKey{code: keyLeft})
				case "H", "1~", "7~":
					keys = append(keys, dashKey{code: keyHome})
				case "F", "4~", "8~":
					keys = append(keys, dashKey{code: keyEnd})
				case "5~":
					keys = append(keys, dashKey{code: keyPgUp})
				case "6~":
					keys = append(keys, dashKey{code: keyPgDn})
				}
				continue
			}
			keys = append(keys, dashKey{code: keyEsc})
			i++
		case c == '\r' || c == '\n':
			keys = append(keys, dashKey{code: keyEnter})
			i++
		case c == 0x03 || c == 0x04:
			keys = append(keys, dashKey{code: keyQuit})
			i++
		case c == '\t':
			keys = append(keys, dashKey{code: keyTab})
			i++
		case c == 0x7f || c == 0x08:
			keys = append(keys, dashKey{code: keyBackspace})
			i++
		case c < 0x20:
			i++
		default:
			r, n := utf8.DecodeRune(b[i:])
			if r != utf8.RuneError {
				keys = append(keys, dashKey{code: keyRune, r: r})
			}
			i += n
		}
	}
	return keys
}

// moveSel moves a list selection for a navigation key: one line for Up and
// Down, ten for Page Up and Page Down, the ends for Home and End. n is the
// number of rows; the selection stays inside them.
func moveSel(sel *int, n int, code int) {
	last := max(n-1, 0)
	switch code {
	case keyUp:
		*sel = max(*sel-1, 0)
	case keyDown:
		*sel = max(min(*sel+1, last), 0)
	case keyPgUp:
		*sel = max(*sel-10, 0)
	case keyPgDn:
		*sel = max(min(*sel+10, last), 0)
	case keyHome:
		*sel = 0
	case keyEnd:
		*sel = last
	}
}
