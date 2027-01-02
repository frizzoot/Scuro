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

// hitSpan is one clickable range recorded during layout.
type hitSpan struct {
	start, end int    // visible cell columns [start, end)
	idx        int    // tab/section index (-1: compact prev, -2: compact next)
	entry      string // key-line entry text
}

// clickSectionRow handles a press at column x (from 0) of the third header
// row: on a section of the screen, or of a VM's details, it opens that one.
// ok is false when the press was not on a section name.
func (m *dashModel) clickSectionRow(x int) (act *app.DashAction, ok bool) {
	if len(m.drawn) < 3 {
		return nil, false
	}
	details := m.headerMode() == modeInfo || m.headerMode() == modeLogs
	g, cur := m.place()
	if details {
		cur = m.detailSec()
	} else if m.inPage() || len(screenSections[g]) < 2 {
		return nil, false
	}
	// Prefer exact cell ranges recorded during the most recent layout pass.
	if len(m.secHits) > 0 {
		for _, h := range m.secHits {
			if x >= h.start && x < h.end {
				switch {
				case h.idx < 0 && details:
					return m.stepDetail(-2*h.idx - 3), true
				case h.idx == -1 && !details && cur > 0:
					m.dropBack()
					return m.gotoSection(g, cur-1), true
				case h.idx == -2 && !details && cur < len(screenSections[g])-1:
					m.dropBack()
					return m.gotoSection(g, cur+1), true
				case h.idx == cur:
					return nil, true
				case h.idx >= 0 && details:
					return m.gotoDetail(h.idx), true
				case h.idx >= 0:
					m.dropBack()
					return m.gotoSection(g, h.idx), true
				}
			}
		}
		return nil, false
	}
	var names []string
	if details {
		names = detailNames[:]
	} else {
		for _, sc := range screenSections[g] {
			names = append(names, sc.name)
		}
	}
	row := string(plainRow(m.drawn[2]))
	from := 0
	for i, n := range names {
		at := strings.Index(row[from:], n)
		if at < 0 {
			return nil, false
		}
		start := textCells(row[:from+at])
		end := start + textCells(n)
		from += at + len(n)
		if x >= start-1 && x <= end {
			if i == cur {
				return nil, true
			}
			if details {
				return m.gotoDetail(i), true
			}
			m.dropBack()
			return m.gotoSection(g, i), true
		}
	}
	return nil, false
}

// clickKeyLine handles a press at column x (from 0) of the key line.
// Uses the exact cell ranges recorded during layout so clicks on gaps or
// clipped labels can never activate an action.
func (m *dashModel) clickKeyLine(x int) *app.DashAction {
	if len(m.keyHits) > 0 {
		for _, h := range m.keyHits {
			if x >= h.start && x < h.end {
				if k, ok := m.keyOfEntry(h.entry); ok {
					return m.key(k)
				}
				return nil
			}
		}
		return nil
	}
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
	tok := strings.Fields(strings.TrimPrefix(entry, "Ctrl-] "))[0]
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
	case tok == "Home":
		return dashKey{code: keyHome}, true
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
