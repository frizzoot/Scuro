package screen

import (
	"fmt"
	"unicode/utf8"
)

// The states of the parser.
const (
	ground  = iota
	escape  // after ESC
	control // after ESC [
	text    // OSC, DCS, APC, PM and SOS: read up to their end, and dropped
)

const maxParams = 32

// parser is where the parser is in the output of the program.
type parser struct {
	state   int
	inter   []byte // intermediate bytes, such as the "(" of ESC ( 0
	private byte   // one of < = > ? after ESC [
	params  []int  // -1 is not given
	sub     []bool // the parameter belongs to the one before it, as in 4:3
	ended   bool   // ESC in a text, maybe the start of its end
	utf     []byte // the start of a character
}

// Write reads output of the program. It always takes all of it.
func (s *Screen) Write(p []byte) (int, error) {
	for _, b := range p {
		s.next(b)
	}
	return len(p), nil
}

func (s *Screen) next(b byte) {
	if s.state == text {
		switch {
		case b == 0x07 || b == 0x18 || b == 0x1a || s.ended && b == '\\':
			s.state = ground
		case s.ended:
			s.state, s.inter = escape, s.inter[:0]
			s.escape(b)
		default:
			s.ended = b == 0x1b
		}
		return
	}
	if len(s.utf) > 0 && b < 0x80 {
		s.utf = s.utf[:0]
		s.put(utf8.RuneError)
	}
	if b < 0x20 || b == 0x7f {
		s.control(b)
		return
	}
	switch s.state {
	case escape:
		s.escape(b)
	case control:
		s.sequence(b)
	default:
		if b < 0x80 {
			s.put(rune(b))
			return
		}
		s.utf = append(s.utf, b)
		for len(s.utf) > 0 && utf8.FullRune(s.utf) {
			r, n := utf8.DecodeRune(s.utf)
			s.utf = s.utf[:copy(s.utf, s.utf[n:])]
			s.put(r)
		}
	}
}

// control handles the control characters. They also work inside a sequence.
func (s *Screen) control(b byte) {
	c := &s.cur
	if b != 0x1b {
		s.last = 0
	}
	switch b {
	case 0x1b:
		s.state, s.inter = escape, s.inter[:0]
	case 0x18, 0x1a: // CAN, SUB
		s.state = ground
	case '\b':
		c.x, c.wrap = max(c.x-1, 0), false
	case '\t':
		s.tab(1)
	case '\n', '\v', '\f':
		s.index()
		if s.lineMode {
			c.x = 0
		}
	case '\r':
		c.x, c.wrap = 0, false
	case 0x0e:
		c.set = 1
	case 0x0f:
		c.set = 0
	}
}

// tab moves the cursor n tab stops to the right, or to the left.
func (s *Screen) tab(n int) {
	c, step := &s.cur, 1
	if n < 0 {
		n, step = -n, -1
	}
	for x := c.x + step; n > 0 && x >= 0 && x < s.cols; x += step {
		c.x, c.wrap = x, false
		if s.tabs[x] {
			n--
		}
	}
}

func (s *Screen) escape(b byte) {
	if b < 0x30 {
		if len(s.inter) < 4 {
			s.inter = append(s.inter, b)
		}
		return
	}
	s.state = ground
	if b != '[' {
		s.last = 0
	}
	if b >= 0x80 {
		return
	}
	if len(s.inter) > 0 {
		switch i := s.inter[0]; {
		case i == '(' || i == ')':
			s.cur.drawing[i-'('] = b == '0'
		case i == '#' && b == '8': // fill the screen, for a test of it
			for y := range s.g.lines {
				for x := range s.g.lines[y].cells {
					s.g.lines[y].cells[x] = cell{r: 'E', width: 1, style: Plain}
				}
			}
			s.top, s.bot = 0, s.rows-1
			s.move(0, 0)
		}
		return
	}
	switch b {
	case '[':
		s.state, s.private = control, 0
		s.params, s.sub = append(s.params[:0], -1), append(s.sub[:0], false)
	case ']', 'P', '_', '^', 'X':
		s.state, s.ended = text, false
	case '7':
		s.g.saved = s.cur
	case '8':
		s.restore()
	case 'D':
		s.index()
	case 'E':
		s.cur.x = 0
		s.index()
	case 'M':
		s.cur.wrap = false
		if s.cur.y == s.top {
			s.down(s.top, 1)
		} else {
			s.cur.y = max(s.cur.y-1, 0)
		}
	case 'H':
		s.tabs[s.cur.x] = true
	case 'c':
		s.reset(s.cols, s.rows)
	}
}

func (s *Screen) restore() {
	s.cur = s.g.saved
	s.cur.x, s.cur.y = min(s.cur.x, s.cols-1), min(s.cur.y, s.rows-1)
}

// sequence reads one byte of a control sequence.
func (s *Screen) sequence(b byte) {
	switch {
	case b >= '0' && b <= '9':
		p := &s.params[len(s.params)-1]
		*p = min(max(*p, 0)*10+int(b-'0'), 65535)
	case b == ';' || b == ':':
		if len(s.params) < maxParams {
			s.params, s.sub = append(s.params, -1), append(s.sub, b == ':')
		}
	case b >= '<' && b <= '?':
		s.private = b
	case b < 0x30:
		if len(s.inter) < 4 {
			s.inter = append(s.inter, b)
		}
	case b < 0x80:
		s.state = ground
		s.run(b)
		s.inter = s.inter[:0]
	default:
		s.state = ground
	}
}

// param is a parameter of a control sequence. 0 and none mean the default.
func (s *Screen) param(i, def int) int {
	if i < len(s.params) && s.params[i] > 0 {
		return s.params[i]
	}
	return def
}

// move puts the cursor at a place, counted from the region in origin mode.
func (s *Screen) move(x, y int) {
	low, high := 0, s.rows-1
	if s.cur.origin {
		low, high = s.top, s.bot
		y += s.top
	}
	s.cur.x, s.cur.y, s.cur.wrap = min(max(x, 0), s.cols-1), min(max(y, low), high), false
}

// run executes a control sequence that ends with b.
func (s *Screen) run(b byte) {
	c, n := &s.cur, s.param(0, 1)
	if b == 'b' {
		for range min(n, s.cols*s.rows) {
			if s.last != 0 {
				s.put(s.last)
			}
		}
		return
	}
	s.last = 0 // only the character directly before can repeat
	if len(s.inter) > 0 || s.private != 0 {
		s.runPrivate(b)
		return
	}
	switch b {
	case 'A', 'F':
		low := 0
		if c.y >= s.top {
			low = s.top
		}
		c.y, c.wrap = max(c.y-n, low), false
		if b == 'F' {
			c.x = 0
		}
	case 'e':
		c.y, c.wrap = min(c.y+n, s.rows-1), false
	case 'B', 'E':
		high := s.rows - 1
		if c.y <= s.bot {
			high = s.bot
		}
		c.y, c.wrap = min(c.y+n, high), false
		if b == 'E' {
			c.x = 0
		}
	case 'C', 'a':
		c.x, c.wrap = min(c.x+n, s.cols-1), false
	case 'D':
		c.x, c.wrap = max(c.x-n, 0), false
	case 'G', '`':
		c.x, c.wrap = min(n, s.cols)-1, false
	case 'd':
		s.move(c.x, n-1)
	case 'H', 'f':
		s.move(s.param(1, 1)-1, n-1)
	case 'I':
		s.tab(n)
	case 'Z':
		s.tab(-n)
	case 'J':
		s.eraseScreen(s.param(0, 0))
	case 'K':
		switch s.param(0, 0) {
		case 0:
			s.clear(c.y, s.after(), s.cols)
		case 1:
			s.clear(c.y, 0, c.x+1)
		case 2:
			s.clear(c.y, 0, s.cols)
		}
	case 'X':
		s.clear(c.y, c.x, min(c.x+n, s.cols))
	case '@':
		c.wrap = false
		s.shift(c.x, n)
	case 'P':
		c.wrap = false
		l := &s.g.lines[c.y]
		n = min(n, s.cols-c.x)
		s.split(l, c.x)
		s.split(l, c.x+n)
		copy(l.cells[c.x:], l.cells[c.x+n:])
		clearCells(l.cells[s.cols-n:], c.style)
		l.wraps = false
	case 'L', 'M':
		if c.y < s.top || c.y > s.bot {
			return
		}
		if b == 'L' {
			s.down(c.y, n)
		} else {
			s.remove(c.y, n)
		}
		c.x, c.wrap = 0, false
	case 'S':
		s.up(s.top, n)
	case 'T':
		if len(s.params) == 1 { // more of them ask for mouse reports
			s.down(s.top, n)
		}
	case 'r':
		top, bot := n-1, min(s.param(1, s.rows), s.rows)-1
		if top < bot {
			s.top, s.bot = top, bot
			s.move(0, 0)
		}
	case 's':
		if s.params[0] < 0 && len(s.params) == 1 {
			s.g.saved = s.cur
		}
	case 'u':
		s.restore()
	case 'h', 'l':
		for _, p := range s.params {
			switch p {
			case 4:
				s.insert = b == 'h'
			case 20:
				s.lineMode = b == 'h'
			}
		}
	case 'g':
		switch s.param(0, 0) {
		case 0:
			s.tabs[c.x] = false
		case 3:
			clear(s.tabs)
		}
	case 'm':
		s.style()
	case 'c':
		if s.param(0, 0) == 0 {
			s.answer("\x1b[?1;2c")
		}
	case 'n':
		switch s.param(0, 0) {
		case 5:
			s.answer("\x1b[0n")
		case 6:
			y := c.y
			if c.origin {
				y -= s.top
			}
			s.answer("\x1b[%d;%dR", y+1, c.x+1)
		}
	}
}

// remove takes lines out. They do not go to the history, because the program
// removes them, and the text after them moves up.
func (s *Screen) remove(from, n int) {
	g := s.g
	s.g = &grid{lines: g.lines}
	s.up(from, n)
	s.g = g
}

// after is the column where the next character goes. In a full line that is the
// one after the last, so that erasing the rest keeps the last character.
func (s *Screen) after() int {
	if s.cur.wrap {
		return s.cols
	}
	return s.cur.x
}

// eraseScreen clears the lines after the cursor (0), before it (1) or all (2),
// or the history (3).
func (s *Screen) eraseScreen(what int) {
	from, to := 0, 0
	switch what {
	case 0:
		s.clear(s.cur.y, s.after(), s.cols)
		from, to = s.cur.y+1, s.rows
	case 1:
		s.clear(s.cur.y, 0, s.cur.x+1)
		to = s.cur.y
	case 2:
		to = s.rows
	case 3:
		s.scrolled += uint64(len(s.history))
		s.history, s.historyCells = nil, 0
	}
	for y := from; y < to; y++ {
		s.clear(y, 0, s.cols)
	}
}

// answer keeps a reply to the program. A program that does not read its
// replies loses them.
func (s *Screen) answer(format string, args ...any) {
	if len(s.reply) < 1024 {
		s.reply = fmt.Appendf(s.reply, format, args...)
	}
}

// runPrivate executes the sequences that are not in the standard.
func (s *Screen) runPrivate(b byte) {
	switch inter := string(s.inter); {
	case inter == "!" && b == 'p': // soft reset
		s.noWrap, s.insert, s.hideCursor, s.lineMode, s.appKeys, s.hold = false, false, false, false, false, false
		s.top, s.bot = 0, s.rows-1
		s.cur = cursor{x: s.cur.x, y: s.cur.y, style: Plain}
		s.g.saved = cursor{style: Plain}
	case inter == "$" && b == 'p' && s.private == '?':
		p := s.param(0, 0)
		if on, known := s.modeIs(p); known {
			state := 2
			if on {
				state = 1
			}
			s.answer("\x1b[?%d;%d$y", p, state)
		} else {
			s.answer("\x1b[?%d;0$y", p)
		}
	case inter != "":
	case s.private == '?' && (b == 'h' || b == 'l'):
		for _, p := range s.params {
			s.mode(p, b == 'h')
		}
	case s.private == '?' && (b == 'J' || b == 'K'): // erase, but not protected text, which does not exist here
		s.private = 0
		s.run(b)
	case s.private == '>' && b == 'c' && s.param(0, 0) == 0:
		s.answer("\x1b[>0;276;0c") // as xterm 276, which vim takes for a good terminal
	}
}

func (s *Screen) mode(p int, on bool) {
	switch p {
	case 1:
		s.appKeys = on
	case 5:
		s.inverse = on
	case 6:
		s.cur.origin = on
		s.move(0, 0)
	case 7:
		s.noWrap = !on
	case 25:
		s.hideCursor = !on
	case 1048:
		if on {
			s.g.saved = s.cur
		} else {
			s.restore()
		}
	case 2004:
		s.paste = on
	case 2026:
		s.hold = on
	case 47, 1047, 1049:
		if on && p == 1049 {
			s.main.saved = s.cur
		}
		if on && !s.Alternate() {
			saved := s.alt.saved
			s.alt = newGrid(s.cols, s.rows, s.cur.style)
			s.alt.saved = saved
			s.g = &s.alt
		} else if !on {
			s.g = &s.main
		}
		if !on && p == 1049 {
			s.restore()
		}
	}
}

// modeIs is the state of a mode, and false for one that this screen ignores.
func (s *Screen) modeIs(p int) (on, known bool) {
	switch p {
	case 1:
		return s.appKeys, true
	case 5:
		return s.inverse, true
	case 6:
		return s.cur.origin, true
	case 7:
		return !s.noWrap, true
	case 25:
		return !s.hideCursor, true
	case 47, 1047, 1049:
		return s.Alternate(), true
	case 2004:
		return s.paste, true
	case 2026:
		return s.hold, true
	}
	return false, false
}

// style executes SGR, the sequence for colors and attributes.
func (s *Screen) style() {
	st := &s.cur.style
	set := func(a Attr, on bool) {
		if st.Attr &^= a; on {
			st.Attr |= a
		}
	}
	for i := 0; i < len(s.params); i++ {
		if s.sub[i] {
			continue // a detail that is not known
		}
		switch p := max(s.params[i], 0); {
		case p == 0:
			*st = Plain
		case p == 1:
			set(Bold, true)
		case p == 2:
			set(Dim, true)
		case p == 3:
			set(Italic, true)
		case p == 4:
			set(Underline, !(i+1 < len(s.params) && s.sub[i+1] && s.params[i+1] == 0)) // 4:0 is none
		case p == 21:
			set(Underline, true)
		case p == 7:
			set(Inverse, true)
		case p == 8:
			set(hidden, true)
		case p == 9:
			set(Strike, true)
		case p == 22:
			set(Bold|Dim, false)
		case p == 23:
			set(Italic, false)
		case p == 24:
			set(Underline, false)
		case p == 27:
			set(Inverse, false)
		case p == 28:
			set(hidden, false)
		case p == 29:
			set(Strike, false)
		case p >= 30 && p <= 37:
			st.FG = Color(p - 30)
		case p == 39:
			st.FG = Default
		case p >= 40 && p <= 47:
			st.BG = Color(p - 40)
		case p == 49:
			st.BG = Default
		case p >= 90 && p <= 97:
			st.FG = Color(p - 90 + 8)
		case p >= 100 && p <= 107:
			st.BG = Color(p - 100 + 8)
		case p == 38 || p == 48 || p == 58:
			color, used, ok := s.color(i)
			i += used
			if ok && p == 38 {
				st.FG = color
			} else if ok && p == 48 {
				st.BG = color
			}
		}
	}
}

// color reads the color after 38 or 48 at i, and says how many parameters it has.
func (s *Screen) color(i int) (c Color, used int, ok bool) {
	rest := s.params[i+1:]
	at := func(k int) uint8 { return uint8(min(max(rest[k], 0), 255)) }
	switch {
	case len(rest) >= 2 && rest[0] == 5:
		return Color(at(1)), 2, true
	case len(rest) >= 5 && rest[0] == 2 && s.sub[i+1] && s.sub[i+5]: // 38:2::R:G:B names a color space
		return RGB(at(2), at(3), at(4)), 5, true
	case len(rest) >= 4 && rest[0] == 2:
		return RGB(at(1), at(2), at(3)), 4, true
	case len(rest) > 0 && (rest[0] == 2 || rest[0] == 5): // not complete
		return 0, len(rest), false
	}
	return 0, 0, false
}
