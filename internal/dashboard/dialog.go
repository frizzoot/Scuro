package dashboard

import (
	"strings"

	"scuro/internal/term"
)

// dialogTone controls whether a menu/result renders as a floating centered
// modal when the terminal has room, and which semantic border accent it uses.
type dialogTone int

const (
	dialogNone    dialogTone = iota // full-page scrollable screen
	dialogSuccess                   // green border (e.g. verified backup)
	dialogWarn                      // amber border (caution / non-destructive confirm)
	dialogDanger                    // red border (failure / destructive confirm)
	dialogInfo                      // blue border (short choice)
)

type dialogChoiceHit struct {
	row        int // screen row (0-indexed)
	start, end int // visible cell columns [start, end)
	idx        int // choice index in menu.items
}

type dialogBounds struct {
	active      bool
	top, bottom int // screen rows [top, bottom)
	left, right int // visible cell columns [left, right)
	choices     []dialogChoiceHit
}

func dialogBorderStyle(tone dialogTone) string {
	switch tone {
	case dialogSuccess:
		return term.AnsiGreen
	case dialogWarn:
		return term.AnsiYellow
	case dialogDanger:
		return term.AnsiRed
	default:
		return term.AnsiBrightBlue
	}
}

// sliceCells returns the runes occupying visible cells [from, to) of s,
// padded with spaces so the result always spans exactly (to - from) cells.
func sliceCells(s string, from, to int) string {
	need := max(to-from, 0)
	if need == 0 {
		return ""
	}
	var b strings.Builder
	col, written := 0, 0
	for _, r := range []rune(stripSGR(s)) {
		rw := runeCells(r)
		if col+rw <= from {
			col += rw
			continue
		}
		if col >= to {
			break
		}
		if col < from {
			// A wide rune straddles the left boundary: emit a space instead.
			b.WriteByte(' ')
			written++
			col += rw
			continue
		}
		if col+rw > to {
			// A wide rune straddles the right boundary: pad with space.
			break
		}
		b.WriteRune(r)
		written += rw
		col += rw
	}
	if written < need {
		b.WriteString(strings.Repeat(" ", need-written))
	}
	return b.String()
}

// compositeDialogLine places a rendered dialog box row (of width boxW) onto a
// dimmed backdrop row at column offset left.
func (m *dashModel) compositeDialogLine(backdrop string, left, boxW, w int, boxSegs []seg) string {
	leftText := sliceCells(backdrop, 0, left)
	rightText := sliceCells(backdrop, left+boxW, w)
	ts := m.activeTheme()
	if ts == nil {
		var b strings.Builder
		if left > 0 {
			if m.color {
				b.WriteString(term.AnsiDim + leftText + term.AnsiOff)
			} else {
				b.WriteString(leftText)
			}
		}
		b.WriteString(m.fitRaw(boxSegs, boxW, true, ""))
		if rightW := w - left - boxW; rightW > 0 {
			if m.color {
				b.WriteString(term.AnsiDim + rightText + term.AnsiOff)
			} else {
				b.WriteString(rightText)
			}
		}
		return b.String()
	}
	canvas := ts.s[surfCanvas]
	var b strings.Builder
	b.WriteString(canvas.base)
	if left > 0 {
		b.WriteString(canvas.mutedCode)
		b.WriteString(leftText)
		b.WriteString(term.AnsiOff)
		b.WriteString(canvas.base)
	}
	b.WriteString(m.fitSurface(boxSegs, boxW, true, surfChrome))
	if rightW := w - left - boxW; rightW > 0 {
		b.WriteString(canvas.mutedCode)
		b.WriteString(rightText)
		b.WriteString(term.AnsiOff)
		b.WriteString(canvas.base)
	}
	return b.String()
}

// wrapCells wraps s into lines whose visible terminal cell width never exceeds
// maxCells, splitting long unbroken tokens (including wide CJK/emoji runes)
// cleanly so no characters are ever silently truncated.
func wrapCells(s string, maxCells int) []string {
	maxCells = max(maxCells, 10)
	var out []string
	line := ""
	lineW := 0
	for _, word := range strings.Fields(s) {
		for textCells(word) > maxCells {
			if line != "" {
				out = append(out, line)
				line, lineW = "", 0
			}
			chunk := headCells([]rune(word), maxCells)
			if len(chunk) == 0 {
				// Defensive: a single rune wider than maxCells (impossible with maxCells>=10).
				r := []rune(word)
				chunk = r[:1]
			}
			out = append(out, string(chunk))
			word = string([]rune(word)[len(chunk):])
		}
		if word == "" {
			continue
		}
		ww := textCells(word)
		if line != "" && lineW+1+ww > maxCells {
			out = append(out, line)
			line, lineW = "", 0
		}
		if line != "" {
			line += " "
			lineW++
		}
		line += word
		lineW += ww
	}
	if line != "" {
		out = append(out, line)
	}
	return out
}

func (m *dashModel) boxBorderGlyphs() (tl, tr, bl, br, h, v string) {
	if m.fine {
		return "╭", "╮", "╰", "╯", "─", "│"
	}
	return "+", "+", "+", "+", "-", "|"
}

// buildFloatingMenu attempts to lay out m.menu as a centered floating box over
// backdrop lines[3 : 3+body]. Returns false when the terminal is too small or
// the dialog is too tall, letting render() fall back to the full-width page.
func (m *dashModel) buildFloatingMenu(lines []string, w, body int) bool {
	if m.menu.tone == dialogNone || w < 64 || body < 8 {
		return false
	}
	boxW := min(max(w-12, 50), 74)
	innerW := boxW - 4 // border + 1-cell padding each side
	if innerW < 30 {
		return false
	}
	tl, tr, bl, br, hz, vt := m.boxBorderGlyphs()
	bStyle := dialogBorderStyle(m.menu.tone)

	type boxRow struct {
		segs      []seg
		choiceIdx int // >= 0 when this row is a selectable choice
	}
	var brows []boxRow

	// Top border with semantic title.
	title := term.Clean(m.menu.title)
	headRule := max(0, boxW-textCells(title)-5)
	brows = append(brows, boxRow{
		segs: []seg{
			{tl + hz + " ", bStyle},
			{title, term.AnsiBold + bStyle},
			{" " + strings.Repeat(hz, headRule) + tr, bStyle},
		},
		choiceIdx: -1,
	})
	emptyRow := func() boxRow {
		return boxRow{
			segs:      []seg{{vt, bStyle}, {strings.Repeat(" ", boxW-2), ""}, {vt, bStyle}},
			choiceIdx: -1,
		}
	}
	textRow := func(text, style string) boxRow {
		clipped := clipRunes([]rune(term.Clean(text)), innerW, false)
		pad := max(innerW-runesCells(clipped), 0)
		return boxRow{
			segs: []seg{
				{vt + " ", bStyle},
				{string(clipped) + strings.Repeat(" ", pad), style},
				{" " + vt, bStyle},
			},
			choiceIdx: -1,
		}
	}

	brows = append(brows, emptyRow())
	var entry []int
	for i, raw := range m.menu.info {
		if strings.TrimSpace(raw) == "" {
			brows = append(brows, emptyRow())
			entry = append(entry, i)
			continue
		}
		style := term.AnsiYellow
		if i < len(m.menu.infoRoles) {
			style = infoRoleStyle(m.menu.infoRoles[i])
		}
		for _, wrapped := range wrapCells(term.Clean(raw), innerW) {
			brows = append(brows, textRow(wrapped, style))
			entry = append(entry, i)
		}
	}
	if len(m.menu.info) > 0 {
		brows = append(brows, emptyRow())
	}

	// Render choices inside the floating box.
	for i, it := range m.menu.items {
		label := term.Clean(it.label)
		if it.note != "" {
			label += " — " + term.Clean(it.note)
		}
		clipped := clipRunes([]rune(label), innerW-2, false)
		sel := i == m.menu.sel
		var rowSegs []seg
		if sel {
			if m.themeOn() {
				pill := " " + string(clipped) + " "
				pad := max(innerW-textCells(pill), 0)
				st := stPillSelect + term.AnsiBold + term.AnsiBrightWhite
				if it.danger {
					st = stPillSelect + term.AnsiBold + term.AnsiRed
				}
				rowSegs = []seg{
					{vt + " ", bStyle},
					{pill, st},
					{strings.Repeat(" ", pad), ""},
					{" " + vt, bStyle},
				}
			} else {
				txt := m.selMarker() + " " + string(clipped)
				pad := max(innerW-textCells(txt), 0)
				rowSegs = []seg{
					{vt + " ", bStyle},
					{txt + strings.Repeat(" ", pad), stRev},
					{" " + vt, bStyle},
				}
			}
		} else {
			txt := "  " + string(clipped)
			pad := max(innerW-textCells(txt), 0)
			st := ""
			if it.danger {
				st = term.AnsiRed
			}
			rowSegs = []seg{
				{vt + " ", bStyle},
				{txt + strings.Repeat(" ", pad), st},
				{" " + vt, bStyle},
			}
		}
		brows = append(brows, boxRow{segs: rowSegs, choiceIdx: i})
	}
	brows = append(brows, emptyRow())
	brows = append(brows, boxRow{
		segs:      []seg{{bl + strings.Repeat(hz, boxW-2) + br, bStyle}},
		choiceIdx: -1,
	})

	if len(brows) > body-2 {
		return false // too tall: fall back to full-page scrollable menu
	}

	// All info fits in view: mark every entry seen so Enter works immediately.
	m.menu.infoPage, m.menu.infoTop = 0, 0
	if len(entry) > 0 {
		m.menu.markShown(innerW, entry, 0, len(entry))
	} else {
		m.menu.infoSeen = true
	}

	top := 3 + (body-len(brows))/2
	left := (w - boxW) / 2
	bounds := dialogBounds{
		active: true,
		top:    top,
		bottom: top + len(brows),
		left:   left,
		right:  left + boxW,
	}
	for i, br := range brows {
		rowIdx := top + i
		if rowIdx >= 3 && rowIdx < len(lines) {
			lines[rowIdx] = m.compositeDialogLine(lines[rowIdx], left, boxW, w, br.segs)
			if br.choiceIdx >= 0 {
				bounds.choices = append(bounds.choices, dialogChoiceHit{
					row:   rowIdx,
					start: left + 1,
					end:   left + boxW - 1,
					idx:   br.choiceIdx,
				})
			}
		}
	}
	m.dialogBox = bounds
	m.overlayStart = top
	return true
}

// buildFloatingConfirm attempts to render a centered floating confirmation box
// for modeConfirm over lines[3 : 3+body]. Returns false if the full question
// cannot fit cleanly, falling back to the existing bottom-anchored overlay.
func (m *dashModel) buildFloatingConfirm(lines []string, w, body int) bool {
	if w < 64 || body < 7 {
		return false
	}
	// Preserve existing refusal to confirm when questionLines() says it doesn't fit.
	if _, fits := m.questionLines(); !fits {
		return false
	}
	boxW := min(max(w-12, 50), 72)
	innerW := boxW - 4
	wrapped := wrapCells(term.Clean(term.Sentence(m.prompt)), innerW)
	if len(wrapped) == 0 {
		return false
	}
	tl, tr, bl, br, hz, vt := m.boxBorderGlyphs()
	tone := dialogWarn
	title := "Confirm"
	if m.promptDanger {
		tone = dialogDanger
		title = "Confirm Action"
	}
	bStyle := dialogBorderStyle(tone)

	var brows [][]seg
	headRule := max(0, boxW-textCells(title)-5)
	brows = append(brows, []seg{
		{tl + hz + " ", bStyle},
		{title, term.AnsiBold + bStyle},
		{" " + strings.Repeat(hz, headRule) + tr, bStyle},
	})
	empty := []seg{{vt, bStyle}, {strings.Repeat(" ", boxW-2), ""}, {vt, bStyle}}
	brows = append(brows, empty)
	for _, l := range wrapped {
		pad := max(innerW-textCells(l), 0)
		brows = append(brows, []seg{
			{vt, bStyle},
			{" " + l + strings.Repeat(" ", pad) + " ", term.AnsiBold + bStyle},
			{vt, bStyle},
		})
	}
	brows = append(brows, empty)
	hint := "Press y to confirm  ·  Any other key to cancel"
	if textCells(hint) > innerW {
		hint = "y Confirm  ·  Other key: Cancel"
	}
	hPad := max(innerW-textCells(hint), 0)
	brows = append(brows, []seg{
		{vt + " ", bStyle},
		{hint + strings.Repeat(" ", hPad), term.AnsiDim},
		{" " + vt, bStyle},
	})
	brows = append(brows, []seg{{bl + strings.Repeat(hz, boxW-2) + br, bStyle}})

	if len(brows) > body-2 {
		return false
	}
	top := 3 + (body-len(brows))/2
	left := (w - boxW) / 2
	for i, segs := range brows {
		rowIdx := top + i
		if rowIdx >= 3 && rowIdx < len(lines) {
			lines[rowIdx] = m.compositeDialogLine(lines[rowIdx], left, boxW, w, segs)
		}
	}
	m.dialogBox = dialogBounds{
		active: true,
		top:    top,
		bottom: top + len(brows),
		left:   left,
		right:  left + boxW,
	}
	m.overlayStart = top
	return true
}
