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

// Internal inline-pill style prefixes recognized by fitSurface and ignored by
// fitRaw so a single row (such as a chrome header, keycap footer, or filter
// strip) can host contrast-verified inset/selected pills without changing seg.
const (
	stPillSelect = "\x01sel\x02"
	stPillInset  = "\x01ins\x02"
)

func stripPillToken(style string) (surfaceRole, string, bool) {
	switch {
	case strings.HasPrefix(style, stPillSelect):
		return surfSelect, strings.TrimPrefix(style, stPillSelect), true
	case strings.HasPrefix(style, stPillInset):
		return surfInset, strings.TrimPrefix(style, stPillInset), true
	}
	return surfCanvas, style, false
}

type surfaceRole int

const (
	surfCanvas surfaceRole = iota // bg0: workspace and tables
	surfChrome                    // bg1: navigation, footer, inspectors, modal interiors
	surfSelect                    // selBg: full-width selection tint
	surfInset                     // bg2: local emphasis (keycaps, inset controls)
	numSurfaces
)

// surfaceTheme holds the actual drawn background, contrast-verified semantic
// foregrounds, and ANSI replacer for one surface of a palette at one color depth.
type surfaceTheme struct {
	bg, fg     uint32
	bgCode     string
	fgCode     string
	base       string // bgCode + fgCode
	accent     uint32
	border     uint32
	muted      uint32
	success    uint32
	warning    uint32
	danger     uint32
	mutedCode  string
	accentCode string
	colors     [16]uint32
	rep        *strings.Replacer
}

// themeSet caches every derived surface for one (palette, depth) pair.
type themeSet struct {
	name  string
	depth int
	s     [numSurfaces]surfaceTheme
}

func drawnColor(c uint32, depth int) uint32 {
	if depth == depth256 {
		return rgb256(color256(c))
	}
	return c
}

func fgCodeFor(c uint32, depth int) string {
	if depth == depth256 {
		return fmt.Sprintf("\033[38;5;%dm", color256(c))
	}
	return fgCode(c)
}

func bgCodeFor(c uint32, depth int) string {
	if depth == depth256 {
		return fmt.Sprintf("\033[48;5;%dm", color256(c))
	}
	return bgCode(c)
}

// deriveSurfaces computes bg0 (canvas), bg1 (chrome), selBg (selection), and
// bg2 (inset) from a palette, ensuring derived surfaces remain distinct from
// the canvas and from each other (prioritizing selection vs. canvas/chrome)
// even after 256-color quantization.
func deriveSurfaces(p palette, depth int) [numSurfaces]uint32 {
	bg0 := p.bg
	d0 := drawnColor(bg0, depth)

	inList := func(c uint32, list []uint32) bool {
		dc := drawnColor(c, depth)
		for _, x := range list {
			if dc == x {
				return true
			}
		}
		return false
	}

	pickDistinct := func(targets []uint32, start, step, maxT, minSep float64, avoid ...uint32) uint32 {
		for _, target := range targets {
			for t := start; t <= maxT+1e-9; t += step {
				cand := mix(bg0, target, t)
				if inList(cand, avoid) {
					continue
				}
				if minSep > 0 && contrast(drawnColor(cand, depth), d0) < minSep {
					continue
				}
				return cand
			}
		}
		// Fallback without minSep if 256-color quantization is tight, still avoiding collisions.
		for _, target := range targets {
			for t := start; t <= maxT+1e-9; t += step {
				cand := mix(bg0, target, t)
				if !inList(cand, avoid) {
					return cand
				}
			}
		}
		return mix(bg0, targets[0], start)
	}

	var bg1, selBg, bg2 uint32
	if p.light {
		bg1 = pickDistinct([]uint32{0x000000, p.fg}, 0.05, 0.025, 0.16, 0, d0)
		d1 := drawnColor(bg1, depth)
		selBg = pickDistinct([]uint32{p.c[4], p.c[12], 0x000000}, 0.15, 0.03, 0.34, 1.20, d0, d1)
		dSel := drawnColor(selBg, depth)
		bg2 = pickDistinct([]uint32{0x000000, p.fg, p.c[6]}, 0.09, 0.03, 0.24, 0, d0, dSel, d1)
	} else {
		bg1 = pickDistinct([]uint32{p.fg, 0xffffff}, 0.07, 0.025, 0.18, 0, d0)
		d1 := drawnColor(bg1, depth)
		// Blend selection toward the palette's blue (or bright blue / fg) with
		// clear separation from both canvas and chrome.
		selTargets := []uint32{p.c[4], p.c[12], p.fg, 0xffffff}
		if contrast(p.c[4], bg0) < 1.5 {
			selTargets = []uint32{p.c[12], p.fg, 0xffffff}
		}
		selBg = pickDistinct(selTargets, 0.22, 0.03, 0.42, 1.22, d0, d1)
		dSel := drawnColor(selBg, depth)
		bg2 = pickDistinct([]uint32{p.fg, 0xffffff, p.c[6]}, 0.13, 0.03, 0.28, 0, d0, dSel, d1)
	}
	return [numSurfaces]uint32{bg0, bg1, selBg, bg2}
}

func buildSurfaceTheme(p palette, bg uint32, depth int, mapDim bool) surfaceTheme {
	fg := readable(p.fg, bg, depth)
	accent := readable(p.c[12], bg, depth)
	border := mix(bg, fg, 0.32)
	muted := readable(mix(bg, fg, 0.68), bg, depth)
	success := readable(p.c[10], bg, depth)
	warning := readable(p.c[11], bg, depth)
	danger := readable(p.c[9], bg, depth)

	bgC := bgCodeFor(bg, depth)
	fgC := fgCodeFor(fg, depth)
	base := bgC + fgC
	mutedC := fgCodeFor(muted, depth)
	accentC := fgCodeFor(accent, depth)

	pairs := []string{term.AnsiOff, term.AnsiOff + base}
	if mapDim {
		// On tinted surfaces, replace terminal dim attenuation with a
		// contrast-verified muted foreground so secondary labels stay >= 4.5:1.
		pairs = append(pairs, term.AnsiDim, mutedC)
	}
	var cols [16]uint32
	for i, c := range p.c {
		rc := readable(c, bg, depth)
		cols[i] = rc
		code := fmt.Sprintf("\033[%dm", 30+i)
		if i >= 8 {
			code = fmt.Sprintf("\033[%dm", 90+i-8)
		}
		pairs = append(pairs, code, fgCodeFor(rc, depth))
	}
	return surfaceTheme{
		bg:         bg,
		fg:         fg,
		bgCode:     bgC,
		fgCode:     fgC,
		base:       base,
		accent:     accent,
		border:     border,
		muted:      muted,
		success:    success,
		warning:    warning,
		danger:     danger,
		mutedCode:  mutedC,
		accentCode: accentC,
		colors:     cols,
		rep:        strings.NewReplacer(pairs...),
	}
}

func buildThemeSet(p palette, depth int) *themeSet {
	bgs := deriveSurfaces(p, depth)
	ts := &themeSet{name: p.name, depth: depth}
	for i := surfaceRole(0); i < numSurfaces; i++ {
		ts.s[i] = buildSurfaceTheme(p, bgs[i], depth, i != surfCanvas)
	}
	return ts
}

func (ts *themeSet) isSurfaceLine(line string) bool {
	for i := surfaceRole(0); i < numSurfaces; i++ {
		if strings.HasPrefix(line, ts.s[i].bgCode) {
			return true
		}
	}
	return false
}

// themeCodes is what turns a drawn screen into a themed one: base selects the
// theme's background and foreground, and rep swaps each of the sixteen colour
// codes for the theme's colour and puts base back after every reset.
func themeCodes(p palette, depth int) (base string, rep *strings.Replacer) {
	ts := buildThemeSet(p, depth)
	c := ts.s[surfCanvas]
	return c.base, c.rep
}

// themeName is the theme to draw with: the saved one (defaulting to Scuro Dark
// when unset), or the one under the cursor while the Theme list is open.
func (m *dashModel) themeName() string {
	name := m.set.Theme
	if m.themeTry && m.mode == modeMenu {
		name = m.themeHover
	}
	if name == "" {
		return defaultTheme
	}
	if name == themeTerminal {
		return ""
	}
	return name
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

// activeTheme returns the cached derived surfaces for the active theme, or nil
// when no bundled theme is active.
func (m *dashModel) activeTheme() *themeSet {
	if !m.themeOn() {
		return nil
	}
	name := m.themeName()
	if m.themeCache != nil && m.themeCache.name == name && m.themeCache.depth == m.depth {
		return m.themeCache
	}
	p, ok := paletteOf(name)
	if !ok {
		return nil
	}
	ts := buildThemeSet(p, m.depth)
	m.themeCache = ts
	m.themeFor, m.themeDepth = name, m.depth
	m.themeBase, m.themeRep = ts.s[surfCanvas].base, ts.s[surfCanvas].rep
	return ts
}

// themed draws a finished screen in the current theme. Without colour (a
// terminal that asked for none) or without a theme it is returned as it is.
func (m *dashModel) themed(screen string) string {
	ts := m.activeTheme()
	if ts == nil {
		return screen
	}
	canvas := ts.s[surfCanvas]
	// Each row is filled to the window's width, so the background covers it
	// on terminals that do not colour what an erase leaves. Lines already
	// rendered on a derived surface (such as a selected row) keep their own
	// background and contrast-verified foregrounds.
	lines := strings.Split(screen, "\n")
	w := max(m.w, 20)
	for i, l := range lines {
		if ts.isSurfaceLine(l) {
			if n := w - visibleWidth(l); n > 0 {
				lines[i] = l + strings.Repeat(" ", n)
			}
			continue
		}
		if n := w - visibleWidth(l); n > 0 {
			l += strings.Repeat(" ", n)
		}
		lines[i] = canvas.rep.Replace(l)
	}
	return canvas.base + strings.Join(lines, "\n")
}

// stripSGR removes ANSI SGR escape sequences (\033[...m) from s.
func stripSGR(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '\033' && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && s[j] != 'm' {
				j++
			}
			if j < len(s) {
				i = j + 1
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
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
