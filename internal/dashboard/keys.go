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

// parseKeys splits one read from the terminal into keys.
func parseKeys(b []byte) []dashKey {
	var keys []dashKey
	for len(b) > 0 {
		k, n := nextKey(b)
		if k.code != keyNone {
			keys = append(keys, k)
		}
		b = b[n:]
	}
	return keys
}

// nextKey is the first key in b and its length in bytes. The key is keyNone
// for what the dashboard does not use. Escape sequences arrive whole in one
// read; a lone ESC byte is the Esc key.
func nextKey(b []byte) (dashKey, int) {
	switch c := b[0]; {
	case c == 0x1b && len(b) > 1 && (b[1] == '[' || b[1] == 'O'):
		seq, n := controlSequence(b)
		if k, ok, size := mouseReport(b, seq, n); ok {
			return k, size
		}
		if seq == "" {
			return dashKey{}, n
		}
		if last := seq[len(seq)-1]; last >= 'A' && last <= 'H' {
			seq = string(last) // arrows and Home/End with modifiers: ESC[1;5A
		}
		return dashKey{code: sequenceKeys[seq]}, n
	case c == 0x1b:
		return dashKey{code: keyEsc}, 1
	case c == '\r' || c == '\n':
		return dashKey{code: keyEnter}, 1
	case c == 0x03 || c == 0x04:
		return dashKey{code: keyQuit}, 1
	case c == 0x1d:
		return dashKey{code: keySwitch}, 1
	case c == '\t':
		return dashKey{code: keyTab}, 1
	case c == 0x7f || c == 0x08:
		return dashKey{code: keyBackspace}, 1
	case c < 0x20:
		return dashKey{}, 1
	}
	r, n := utf8.DecodeRune(b)
	if r == utf8.RuneError {
		return dashKey{}, n
	}
	return dashKey{code: keyRune, r: r}, n
}

// sequenceKeys are the keys that a terminal sends as a control sequence.
var sequenceKeys = map[string]int{
	"Z": keyBackTab, "A": keyUp, "B": keyDown, "C": keyRight, "D": keyLeft,
	"H": keyHome, "1~": keyHome, "7~": keyHome, "F": keyEnd, "4~": keyEnd, "8~": keyEnd,
	"5~": keyPgUp, "6~": keyPgDn,
}

// controlSequence is what follows ESC [ or ESC O at the start of b, and the
// length of all of it. It is "" when b ends before the sequence does.
func controlSequence(b []byte) (string, int) {
	for j := 2; j < len(b); j++ {
		if b[j] >= 0x40 && b[j] <= 0x7e {
			return string(b[2 : j+1]), j + 1
		}
	}
	return "", len(b)
}

// mouseReport reads a mouse report at the start of b, whose control sequence
// is seq with n bytes. ok is false when it is none.
func mouseReport(b []byte, seq string, n int) (k dashKey, ok bool, size int) {
	switch {
	case seq == "M" && b[1] == '[':
		// The old form: three bytes follow.
		if n+3 > len(b) {
			return dashKey{}, true, len(b)
		}
		k, _ = mouseEvent(int(b[n])-32, int(b[n+1])-32, int(b[n+2])-32, true)
		return k, true, n + 3
	case seq != "" && seq[0] == '<':
		var btn, x, y int
		if got, _ := fmt.Sscanf(seq[1:len(seq)-1], "%d;%d;%d", &btn, &x, &y); got == 3 {
			k, _ = mouseEvent(btn, x, y, seq[len(seq)-1] == 'M')
		}
		return k, true, n
	}
	return dashKey{}, false, 0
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
