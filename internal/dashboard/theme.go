package dashboard

import (
	"fmt"
	"math"
	"strings"

	"scuro/internal/term"
)

// Themes (Settings: Theme). Without one the dashboard uses the terminal's own
// sixteen colours, as it always did. With one, the whole screen is drawn in
// the theme's colours: its background and foreground, and each of the sixteen
// colours as a 24-bit colour, so it looks the same on every terminal that
// knows 24-bit colour. Nothing else changes: what is green stays "the green
// of the theme".
//
// The theme is applied to the finished screen, in one place (themed), so no
// screen needs to know about it.

func paletteOf(name string) (palette, bool) {
	for _, p := range palettes {
		if p.name == name {
			return p, true
		}
	}
	return palette{}, false
}

// luminance is the relative luminance of a colour, 0 (black) to 1 (white),
// from linear sRGB as WCAG defines it.
func luminance(c uint32) float64 {
	ch := func(v uint32) float64 {
		f := float64(v&0xff) / 255
		if f <= 0.04045 {
			return f / 12.92
		}
		return math.Pow((f+0.055)/1.055, 2.4)
	}
	return 0.2126*ch(c>>16) + 0.7152*ch(c>>8) + 0.0722*ch(c)
}

// contrast is the contrast ratio of two colours, 1 (the same) to 21.
func contrast(a, b uint32) float64 {
	la, lb := luminance(a), luminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

// minContrast is the contrast every theme colour has against the theme's
// background once drawn (4.5:1, the usual target for ordinary text). A
// colour below it is drawn as the nearest shade that reaches it.
const minContrast = 4.5

// readable is c, or the nearest shade of c toward white (on a dark
// background) or black (on a light one) that has minContrast against bg as
// the terminal will draw both: in 24-bit colour, or after rounding to the
// 256-colour table. It is worked out once per theme, not while drawing.
func readable(c, bg uint32, depth int) uint32 {
	drawn := func(x uint32) uint32 {
		if depth == depth256 {
			return rgb256(color256(x))
		}
		return x
	}
	target := uint32(0xffffff)
	if luminance(bg) > 0.5 {
		target = 0
	}
	for i := 0; i <= 40; i++ {
		x := mix(c, target, float64(i)/40)
		if contrast(drawn(x), drawn(bg)) >= minContrast {
			return x
		}
	}
	return target
}

// mix is a colour t of the way from a to b.
func mix(a, b uint32, t float64) uint32 {
	ch := func(sh uint) uint32 {
		x, y := float64(a>>sh&0xff), float64(b>>sh&0xff)
		return uint32(math.Round(x+(y-x)*t)) << sh
	}
	return ch(16) | ch(8) | ch(0)
}

// rgb256 is the 24-bit colour of an entry of the 256-colour table that
// color256 returns (16 to 255).
func rgb256(i int) uint32 {
	if i >= 232 {
		g := uint32(8 + 10*(i-232))
		return g<<16 | g<<8 | g
	}
	steps := [6]uint32{0, 95, 135, 175, 215, 255}
	i -= 16
	return steps[i/36]<<16 | steps[i/6%6]<<8 | steps[i%6]
}

func fgCode(c uint32) string {
	return fmt.Sprintf("\033[38;2;%d;%d;%dm", c>>16&0xff, c>>8&0xff, c&0xff)
}

func bgCode(c uint32) string {
	return fmt.Sprintf("\033[48;2;%d;%d;%dm", c>>16&0xff, c>>8&0xff, c&0xff)
}

// themeCodes is what turns a drawn screen into a themed one: base selects the
// theme's background and foreground, and rep swaps each of the sixteen colour
// codes for the theme's colour and puts base back after every reset.
func themeCodes(p palette, depth int) (base string, rep *strings.Replacer) {
	fgCode, bgCode := fgCode, bgCode
	if depth == depth256 {
		fgCode = func(c uint32) string { return fmt.Sprintf("\033[38;5;%dm", color256(c)) }
		bgCode = func(c uint32) string { return fmt.Sprintf("\033[48;5;%dm", color256(c)) }
	}
	base = bgCode(p.bg) + fgCode(readable(p.fg, p.bg, depth))
	pairs := []string{term.AnsiOff, term.AnsiOff + base}
	for i, c := range p.c {
		c = readable(c, p.bg, depth)
		code := fmt.Sprintf("\033[%dm", 30+i)
		if i >= 8 {
			code = fmt.Sprintf("\033[%dm", 90+i-8)
		}
		pairs = append(pairs, code, fgCode(c))
	}
	return base, strings.NewReplacer(pairs...)
}

// themeName is the theme to draw with: the saved one, or the one under the
// cursor while the Theme list is open.
func (m *dashModel) themeName() string {
	if m.themeTry && m.mode == modeMenu {
		return m.themeHover
	}
	return m.set.Theme
}

// themeOn says a theme is drawn: one is chosen and the terminal has the
// colours for it. A terminal with only its own sixteen keeps them.
func (m *dashModel) themeOn() bool {
	if !m.color || m.depth == depth16 {
		return false
	}
	_, ok := paletteOf(m.themeName())
	return ok
}

// themed draws a finished screen in the current theme. Without colour (a
// terminal that asked for none) or without a theme it is returned as it is.
func (m *dashModel) themed(screen string) string {
	name := m.themeName()
	if !m.themeOn() {
		return screen
	}
	if m.themeFor != name || m.themeRep == nil || m.themeDepth != m.depth {
		p, ok := paletteOf(name)
		if !ok {
			return screen
		}
		m.themeBase, m.themeRep = themeCodes(p, m.depth)
		m.themeFor, m.themeDepth = name, m.depth
	}
	// Each row is filled to the window's width, so the background covers it
	// on terminals that do not colour what an erase leaves.
	lines := strings.Split(screen, "\n")
	for i, l := range lines {
		if n := max(m.w, 20) - visibleWidth(l); n > 0 {
			lines[i] = l + strings.Repeat(" ", n)
		}
	}
	return m.themeBase + m.themeRep.Replace(strings.Join(lines, "\n"))
}

// visibleWidth counts the characters of a drawn row, leaving out its colour
// codes (ESC [ ... m, the only sequences a row holds).
func visibleWidth(s string) int {
	n, esc := 0, false
	for _, r := range s {
		switch {
		case esc:
			esc = r != 'm'
		case r == '\033':
			esc = true
		default:
			n += runeCells(r)
		}
	}
	return n
}
