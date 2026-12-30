package dashboard

import (
	"regexp"
	"strings"

	"scuro/internal/app"
)

// What a press of the mouse does beyond the rows of a list (see mouseKey):
// the section names in the third header row, and the entries of the key line
// at the bottom, which do what their key does. Both are found in the screen as
// it was drawn, so a press always means what the person saw.

var ansiSeq = regexp.MustCompile("\x1b\\[[0-9;?]*[ -/]*[@-~]")

// plainRow is a drawn row without its colours, as runes.
func plainRow(s string) []rune { return []rune(ansiSeq.ReplaceAllString(s, "")) }

// clickSectionRow handles a press at column x (from 0) of the third header
// row: on a section of the screen, or of a VM's details, it opens that one.
// ok is false when the press was not on a section name.
func (m *dashModel) clickSectionRow(x int) (act *app.DashAction, ok bool) {
	if len(m.drawn) < 3 {
		return nil, false
	}
	var names []string
	details := m.headerMode() == modeInfo || m.headerMode() == modeLogs
	g, cur := m.place()
	switch {
	case details:
		names = detailNames[:]
		cur = m.detailSec()
	case m.inPage():
		return nil, false
	default:
		for _, sc := range screenSections[g] {
			names = append(names, sc.name)
		}
		if len(names) < 2 {
			return nil, false
		}
	}
	row := string(plainRow(m.drawn[2]))
	// In compact narrow mode ("← [Active] →"), the arrows step to adjacent sections.
	if !details {
		active := "[" + names[cur] + "]"
		if at := strings.Index(row, active); at >= 0 && len(names) > 1 {
			allShown := true
			scan := 0
			for _, n := range names {
				idx := strings.Index(row[scan:], n)
				if idx < 0 {
					allShown = false
					break
				}
				scan += idx + len(n)
			}
			if !allShown {
				start := textCells(row[:at])
				end := start + textCells(active)
				if cur > 0 {
					if prev := strings.Index(row[:at], "←"); prev >= 0 {
						pCol := textCells(row[:prev])
						if x >= pCol && x < start {
							m.dropBack()
							return m.gotoSection(g, cur-1), true
						}
					}
				}
				if x >= start && x < end {
					return nil, true
				}
				if cur < len(names)-1 {
					if next := strings.Index(row[at+len(active):], "→"); next >= 0 {
						nCol := textCells(row[:at+len(active)+next])
						if x >= end && x <= nCol+1 {
							m.dropBack()
							return m.gotoSection(g, cur+1), true
						}
					}
				}
				return nil, false
			}
		}
	}
	from := 0
	for i, n := range names {
		at := strings.Index(row[from:], n)
		if at < 0 {
			return nil, false
		}
		start := textCells(row[:from+at])
		end := start + textCells(n)
		from += at + len(n)
		// The brackets or spaces around a name count as part of it.
		if x >= start-1 && x <= end {
			if i == cur {
				return nil, true
			}
			if details {
				return m.gotoDetail(i), true
			}
			m.dropBack() // a deliberate move, as with [ and ]
			return m.gotoSection(g, i), true
		}
	}
	return nil, false
}

// clickKeyLine handles a press at column x (from 0) of the key line.
// Match full entries so a clipped label cannot activate an action.
func (m *dashModel) clickKeyLine(x int) *app.DashAction {
	start := 1 // the key line's left gutter
	for _, entry := range strings.Split(m.keyHint(max(m.w, 20)), "  ") {
		end := start + textCells(entry)
		if end > m.w {
			return nil
		}
		if x >= start && x < end {
			if k, ok := m.keyOfEntry(entry); ok {
				return m.key(k)
			}
			return nil
		}
		start = end + 2
	}
	return nil
}

// keyOfEntry is the key a key-line entry names.
func (m *dashModel) keyOfEntry(entry string) (dashKey, bool) {
	tok := strings.Fields(entry)[0]
	switch {
	case tok == "Any" || tok == "Other:":
		// "Any other key: Cancel" on a question, "... Back" on the help.
		switch m.mode {
		case modeConfirm:
			return dashKey{code: keyRune, r: 'n'}, true
		case modeHelp:
			return dashKey{code: keyEsc}, true
		}
		return dashKey{}, false
	case tok == "Enter":
		return dashKey{code: keyEnter}, true
	case tok == "Esc":
		return dashKey{code: keyEsc}, true
	case tok == "Tab":
		return dashKey{code: keyTab}, true
	case tok == "End":
		return dashKey{code: keyEnd}, true
	case tok == "↑":
		return dashKey{code: keyUp}, true
	case tok == "↓":
		return dashKey{code: keyDown}, true
	}
	if r := []rune(tok); len(r) == 1 && r[0] > ' ' && r[0] < 0x7f {
		return dashKey{code: keyRune, r: r[0]}, true
	}
	return dashKey{}, false
}

// wheel scrolls: where a page scrolls with PgUp and PgDn (the sections of a VM's
// details), by pages, elsewhere like the arrow keys.
func (m *dashModel) wheel(up bool) *app.DashAction {
	code := keyDown
	if up {
		code = keyUp
	}
	if m.mode == modeInfo && m.infoSec != detOverview {
		code = keyPgDn
		if up {
			code = keyPgUp
		}
	}
	return m.key(dashKey{code: code})
}
