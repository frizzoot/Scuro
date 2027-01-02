// Package screen holds what a terminal shows. It reads the output of a program
// and keeps the characters, their styles and the cursor, as a terminal does. A
// client draws from that and never gets a control sequence of the program.
package screen

import (
	"strings"
	"unicode"

	"scuro/internal/textsafe"
)

// Limits of a screen. The output of a program decides how much of them is used.
const (
	MaxCols = 500
	MaxRows = 200
	// Lines and cells that left the top of the screen.
	maxHistory      = 5000
	maxHistoryCells = 400000
	// Combining marks of one character, in bytes.
	maxMarks = 16
)

// Color is a color of the palette (0 to 255), a color made with RGB, or Default.
type Color int32

// Default is the color of the client for text or for the background.
const Default Color = -1

const rgbFlag = 1 << 24

// RGB is a color that is not in the palette.
func RGB(r, g, b uint8) Color { return rgbFlag | Color(r)<<16 | Color(g)<<8 | Color(b) }

// RGB returns the parts of a color, and false for one of the palette or Default.
func (c Color) RGB() (r, g, b uint8, ok bool) {
	return uint8(c >> 16), uint8(c >> 8), uint8(c), c >= rgbFlag
}

// Attr is a set of text attributes.
type Attr uint8

// The text attributes.
const (
	Bold Attr = 1 << iota
	Dim
	Italic
	Underline
	Inverse
	Strike
	hidden // the client gets spaces
)

// Style is how a character looks.
type Style struct {
	FG, BG Color
	Attr   Attr
}

// Plain is the style of text without one.
var Plain = Style{FG: Default, BG: Default}

// cell is one character position. The second half of a wide character has no
// width of its own.
type cell struct {
	r     rune // 0 is empty
	marks string
	width uint8
	style Style
}

type line struct {
	cells []cell
	wraps bool // the text continues in the next line
}

// Run is a part of a line with one style.
type Run struct {
	Text  string
	Cols  int // the width of Text
	Style Style
}

// Line is one line of the screen. It has no runs for the empty cells at its end.
type Line struct {
	Runs  []Run
	Wraps bool // the text continues in the next line
}

// Equal reports whether both lines look the same.
func (l Line) Equal(o Line) bool {
	if l.Wraps != o.Wraps || len(l.Runs) != len(o.Runs) {
		return false
	}
	for i, r := range l.Runs {
		if r != o.Runs[i] {
			return false
		}
	}
	return true
}

// Text is the text of the line.
func (l Line) Text() string {
	var b strings.Builder
	for _, r := range l.Runs {
		b.WriteString(r.Text)
	}
	return b.String()
}

// cursor is where the next character goes, with what DECSC keeps.
type cursor struct {
	x, y    int
	style   Style
	wrap    bool // the line is full: the next character goes to the next line
	drawing [2]bool
	set     int
	origin  bool
}

// grid is one of the two screens of a terminal.
type grid struct {
	lines []line
	saved cursor
}

// Screen is a terminal without a display. Only one goroutine may use it at a time.
type Screen struct {
	cols, rows int
	main, alt  grid
	g          *grid // the one that shows
	cur        cursor
	top, bot   int // the lines that scroll
	tabs       []bool
	last       rune // for REP

	history      []line
	historyCells int
	scrolled     uint64

	noWrap, insert, hideCursor, lineMode     bool
	appKeys, paste, hold, inverse, alternate bool

	parser
	reply []byte
}

// New returns an empty screen. Its size is kept in the limits.
func New(cols, rows int) *Screen {
	s := &Screen{}
	s.reset(limit(cols, MaxCols), limit(rows, MaxRows))
	return s
}

func limit(n, most int) int { return min(max(n, 1), most) }

func (s *Screen) reset(cols, rows int) {
	*s = Screen{cols: cols, rows: rows, bot: rows - 1, reply: s.reply, scrolled: s.scrolled + uint64(len(s.history))}
	s.main, s.alt = newGrid(cols, rows, Plain), newGrid(cols, rows, Plain)
	s.g = &s.main
	s.cur.style = Plain
	s.tabs = make([]bool, MaxCols)
	for i := 8; i < len(s.tabs); i += 8 {
		s.tabs[i] = true
	}
}

func newGrid(cols, rows int, st Style) grid {
	g := grid{lines: make([]line, rows), saved: cursor{style: Plain}}
	for i := range g.lines {
		g.lines[i] = blank(cols, st)
	}
	return g
}

// blank is an empty line. It keeps the background of st, as xterm does.
func blank(cols int, st Style) line {
	l := line{cells: make([]cell, cols)}
	clearCells(l.cells, st)
	return l
}

func clearCells(cells []cell, st Style) {
	for i := range cells {
		cells[i] = cell{width: 1, style: Style{FG: Default, BG: st.BG}}
	}
}

// Size is the size in characters.
func (s *Screen) Size() (cols, rows int) { return s.cols, s.rows }

// Cursor is where the cursor is, and whether the program shows it.
func (s *Screen) Cursor() (col, row int, visible bool) { return s.cur.x, s.cur.y, !s.hideCursor }

// Alternate reports whether a full-screen program uses the second screen, which
// has no history.
func (s *Screen) Alternate() bool { return s.g == &s.alt }

// Holding reports whether the program asked to show its changes later, together.
func (s *Screen) Holding() bool { return s.hold }

// History is the number of lines that left the top of the screen and are kept.
func (s *Screen) History() int {
	if s.Alternate() {
		return 0
	}
	return len(s.history)
}

// Scrolled is the number of lines that ever left the top of the screen.
func (s *Screen) Scrolled() uint64 { return s.scrolled + uint64(len(s.history)) }

// Replies returns what the terminal answers to the program, once. An answer
// has only numbers of the terminal, never text of the program.
func (s *Screen) Replies() []byte {
	r := s.reply
	s.reply = nil
	return r
}

// Line is a line of the screen, from 0 at its top. A negative number is a line
// of the history, and -1 is the newest of them.
func (s *Screen) Line(y int) Line {
	var l line
	switch {
	case y >= 0 && y < s.rows:
		l = s.g.lines[y]
	case y < 0 && -y <= s.History():
		l = s.history[len(s.history)+y]
	default:
		return Line{}
	}
	return l.runs(s.cols, s.inverse)
}

func (l line) runs(cols int, inverse bool) Line {
	out := Line{Wraps: l.wraps}
	cells := l.cells[:min(len(l.cells), cols)]
	end := len(cells)
	if !inverse {
		end = min(end, l.end())
	}
	var text strings.Builder
	var run Run
	flush := func() {
		if run.Cols > 0 {
			run.Text = text.String()
			out.Runs = append(out.Runs, run)
		}
		text.Reset()
		run = Run{}
	}
	for i, c := range cells[:end] {
		if c.width == 0 {
			continue
		}
		st := c.style
		r, marks := c.r, c.marks
		if r == 0 || st.Attr&hidden != 0 {
			r, marks = ' ', ""
		}
		st.Attr &^= hidden
		if inverse {
			st.Attr ^= Inverse
		}
		// A wide character has a run of its own, so that a client can give it the
		// width that it has here. So does one that the edge cuts.
		wide := c.width == 2
		if wide || run.Cols > 0 && run.Style != st {
			flush()
		}
		run.Style = st
		text.WriteRune(r)
		text.WriteString(marks)
		run.Cols += min(int(c.width), len(cells)-i)
		if wide {
			flush()
		}
	}
	flush()
	return out
}

// Resize changes the size. Lines are not wrapped again. Lines at the top go to
// the history or come back from it, so that the cursor stays where its text is.
func (s *Screen) Resize(cols, rows int) {
	cols, rows = limit(cols, MaxCols), limit(rows, MaxRows)
	if cols == s.cols && rows == s.rows {
		return
	}
	for _, g := range []*grid{&s.main, &s.alt} {
		c := &g.saved // the main screen gets this one back when the second one ends
		if g == s.g {
			c = &s.cur
		}
		move := min(rows-1-c.y, 0)
		if g == &s.main {
			for _, l := range g.lines[:-move] {
				s.keep(l)
			}
			if rows > s.rows {
				move = min(rows-s.rows, len(s.history))
				g.lines = append(s.takeBack(move), g.lines...)
			}
		}
		if move < 0 {
			g.lines = g.lines[-move:]
		}
		c.y += move
		if g == s.g {
			g.saved.y += move
		}
		for len(g.lines) < rows {
			g.lines = append(g.lines, line{})
		}
		g.lines = append([]line(nil), g.lines[:rows]...)
		for i := range g.lines {
			g.lines[i].fit(cols)
		}
	}
	s.cols, s.rows, s.top, s.bot = cols, rows, 0, rows-1
	for _, c := range []*cursor{&s.cur, &s.main.saved, &s.alt.saved} {
		c.wrap = c.wrap && c.x == cols-1
		c.x, c.y = min(c.x, cols-1), min(max(c.y, 0), rows-1)
	}
}

// takeBack removes the newest n lines from the history.
func (s *Screen) takeBack(n int) []line {
	at := len(s.history) - n
	lines := append([]line(nil), s.history[at:]...)
	for _, l := range lines {
		s.historyCells -= len(l.cells)
	}
	clear(s.history[at:])
	s.history = s.history[:at]
	return lines
}

// end is the number of cells without the empty ones at the end.
func (l line) end() int {
	n := len(l.cells)
	for n > 0 && l.cells[n-1] == (cell{width: 1, style: Plain}) {
		n--
	}
	return n
}

// fit gives a line its width on the screen.
func (l *line) fit(cols int) {
	if n := len(l.cells); n > cols {
		if l.cells[cols-1].width == 2 {
			clearCells(l.cells[cols-1:cols], l.cells[cols-1].style)
		}
		l.cells, l.wraps = l.cells[:cols:cols], false
	} else if n < cols {
		cells := make([]cell, cols)
		clearCells(cells[copy(cells, l.cells):], Plain)
		l.cells = cells
	}
}

// keep adds a line to the history, without the empty cells at its end.
func (s *Screen) keep(l line) {
	end := l.end()
	l.cells = append([]cell(nil), l.cells[:end]...)
	s.history = append(s.history, l)
	s.historyCells += end
	drop := 0
	for cells := s.historyCells; len(s.history)-drop > maxHistory || cells > maxHistoryCells; drop++ {
		cells -= len(s.history[drop].cells)
		s.historyCells = cells
	}
	if drop > 0 {
		clear(s.history[:drop]) // so that their memory can go
		s.history = s.history[drop:]
		s.scrolled += uint64(drop)
	}
}

// up scrolls the lines from the given one to the end of the region up.
func (s *Screen) up(from, n int) {
	n = min(n, s.bot-from+1)
	for range n {
		if from == 0 && s.g == &s.main {
			s.keep(s.g.lines[0])
		}
		l := s.g.lines[from]
		copy(s.g.lines[from:s.bot], s.g.lines[from+1:s.bot+1])
		s.recycle(&l, s.bot)
	}
}

// down scrolls the lines from the given one to the end of the region down.
func (s *Screen) down(from, n int) {
	n = min(n, s.bot-from+1)
	for range n {
		l := s.g.lines[s.bot]
		copy(s.g.lines[from+1:s.bot+1], s.g.lines[from:s.bot])
		s.recycle(&l, from)
	}
}

func (s *Screen) recycle(l *line, y int) {
	clearCells(l.cells, s.cur.style)
	l.wraps = false
	s.g.lines[y] = *l
}

// index moves the cursor to the next line, and scrolls at the end of the region.
func (s *Screen) index() {
	s.cur.wrap = false
	if s.cur.y == s.bot {
		s.up(s.top, 1)
	} else if s.cur.y < s.rows-1 {
		s.cur.y++
	}
}

// put writes one character at the cursor.
func (s *Screen) put(r rune) {
	c := &s.cur
	if c.drawing[c.set] && r >= 0x60 && r <= 0x7e {
		r = lineDrawing[r-0x60]
	}
	w := textsafe.Cells(r)
	if !shown(r) {
		return
	}
	if w == 0 {
		s.combine(r)
		return
	}
	if w > s.cols {
		return
	}
	s.last = r
	if fits := c.x+w <= s.cols; s.noWrap && !fits {
		return
	} else if !s.noWrap && (c.wrap || !fits) {
		if !c.wrap { // a wide character that leaves the last column empty
			s.clear(c.y, c.x, s.cols)
		}
		s.g.lines[c.y].wraps = true
		c.x = 0
		s.index()
	}
	c.wrap = false
	l := &s.g.lines[c.y]
	if s.insert {
		s.shift(c.x, w)
	}
	s.split(l, c.x)
	s.split(l, c.x+w)
	l.cells[c.x] = cell{r: r, width: uint8(w), style: c.style}
	if w == 2 {
		l.cells[c.x+1] = cell{style: c.style}
	}
	if c.x += w; c.x >= s.cols {
		c.x, c.wrap, l.wraps = s.cols-1, true, false
	}
}

// shown reports whether a character is for a terminal. Others would change how a
// client shows the rest of the line, such as the marks for the direction of text.
func shown(r rune) bool {
	return r == 0x200d || !unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp)
}

func (s *Screen) combine(r rune) {
	x := s.cur.x
	if !s.cur.wrap {
		x--
	}
	cells := s.g.lines[s.cur.y].cells
	if x > 0 && cells[x].width == 0 {
		x--
	}
	if x >= 0 && cells[x].r != 0 && len(cells[x].marks) < maxMarks {
		cells[x].marks += string(r)
	}
}

// split clears the wide character that a change at x would cut in two.
func (s *Screen) split(l *line, x int) {
	if x > 0 && x < len(l.cells) && l.cells[x].width == 0 {
		for i := x - 1; i <= x; i++ {
			l.cells[i] = cell{width: 1, style: l.cells[i].style}
		}
	}
}

// shift makes room for n characters at x.
func (s *Screen) shift(x, n int) {
	l := &s.g.lines[s.cur.y]
	n = min(n, s.cols-x)
	s.split(l, x)
	copy(l.cells[x+n:], l.cells[x:])
	s.clear(s.cur.y, x, x+n)
	s.edge(l)
}

// edge clears half a wide character at the end of a line.
func (s *Screen) edge(l *line) {
	if i := len(l.cells) - 1; l.cells[i].width == 2 {
		l.cells[i] = cell{width: 1, style: l.cells[i].style}
	}
}

// clear empties the cells of a line from one column up to another one.
func (s *Screen) clear(y, from, to int) {
	l := &s.g.lines[y]
	s.split(l, from)
	s.split(l, to)
	clearCells(l.cells[from:to], s.cur.style)
	if to == s.cols {
		l.wraps = false
	}
}

var lineDrawing = []rune("◆▒␉␌␍␊°±␤␋┘┐┌└┼⎺⎻─⎼⎽├┤┴┬│≤≥π≠£·")
