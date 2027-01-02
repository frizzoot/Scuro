package dashboard

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// New file and copy file, in the Policy Files section of the Access screen. Both
// write a file into the first policy directory the user can write to (the
// directory of the file copied, when it can take the copy), never over a file,
// then show it selected and say where it went. A new file has the content of
// `scuro policy new`; a copy has the same bytes as its source, the hostname
// in it included.

const opPolicyWrite = "dashboard-policy-write"

// write a new policy file

// textState is a line typed with the keyboard, shown at the bottom.
type textState struct {
	prompt string
	buf    []rune
	back   dashMode
	done   func(string) *app.DashAction
}

// menuItem is one choice of a small menu.
// group and key are used by the grouped actions menu; danger draws the label in red.
type menuItem struct {
	label, note, group, key string
	danger                  bool
}

type infoRole int

const (
	infoDefault infoRole = iota
	infoPlain
	infoHeading
	infoMeta
	infoWarn
	infoDanger
)

type infoLine struct {
	text string
	role infoRole
}

func infoRoleStyle(r infoRole) string {
	switch r {
	case infoPlain:
		return ""
	case infoHeading:
		return term.AnsiBold + term.AnsiBrightWhite
	case infoMeta:
		return term.AnsiDim
	case infoWarn:
		return term.AnsiYellow
	case infoDanger:
		return term.AnsiBold + term.AnsiRed
	default:
		return term.AnsiYellow
	}
}

type menuState struct {
	title string
	items []menuItem
	sel   int
	back  dashMode
	done  func(i int) *app.DashAction
	// hover, when set, hears of each move of the cursor (a theme shown
	// before it is chosen).
	hover func(i int)
	// esc, when set, is what Esc and q do after leaving the menu: a step
	// back to the choice before it, rather than to where the flow began.
	esc func() *app.DashAction
	// info is text shown above the choices, such as the changes a choice
	// makes. When it is longer than the window, PgUp and PgDn scroll it,
	// the choices stay in view, and only the first choice can be taken
	// until every line was shown.
	info      []string
	infoRoles []infoRole
	infoTop   int          // first line shown
	infoPage  int          // lines shown at once, 0 when all fit
	infoSeen  bool         // every entry of info was shown whole
	infoDone  []bool       // the entries shown whole
	infoWidth int          // the width infoShown counts lines at
	infoShown map[int]bool // the wrapped lines shown at infoWidth
	infoNext  int          // the first wrapped line not shown yet
	tone      dialogTone   // non-zero renders as a centered floating dialog when room permits
}

func (m *dashModel) askText(prompt string, back dashMode, done func(string) *app.DashAction) {
	m.text = textState{prompt: prompt, back: back, done: done}
	m.mode = modeText
}

func (m *dashModel) askMenu(title string, items []menuItem, sel int, back dashMode, done func(int) *app.DashAction) {
	m.menu = menuState{title: title, items: items, sel: sel, back: back, done: done}
	m.themeTry = false
	m.mode = modeMenu
}

// askMenuInfo is askMenu with lines of text above the choices.
func (m *dashModel) askMenuInfo(title string, info []string, items []menuItem, sel int, back dashMode, done func(int) *app.DashAction) {
	m.askMenu(title, items, sel, back, done)
	m.menu.info = info
}

// askMenuStyled is askMenuInfo with caller-assigned semantic roles for each line.
func (m *dashModel) askMenuStyled(title string, lines []infoLine, items []menuItem, sel int, back dashMode, done func(int) *app.DashAction) {
	info := make([]string, len(lines))
	roles := make([]infoRole, len(lines))
	for i, l := range lines {
		info[i], roles[i] = l.text, l.role
	}
	m.askMenu(title, items, sel, back, done)
	m.menu.info = info
	m.menu.infoRoles = roles
}

func (m *dashModel) textKey(k dashKey) *app.DashAction {
	t := &m.text
	switch k.code {
	case keyEsc:
		m.mode = t.back
		m.say("Cancelled", false)
	case keyBackspace:
		if len(t.buf) > 0 {
			t.buf = t.buf[:len(t.buf)-1]
		}
	case keyRune:
		if len(t.buf) < 200 {
			t.buf = append(t.buf, k.r)
		}
	case keyEnter:
		m.mode = t.back
		return t.done(strings.TrimSpace(string(t.buf)))
	}
	return nil
}

// textPrompt is the line where the text is typed, and the column of the
// cursor in it. A text longer than the window shows its end.
func (m *dashModel) textPrompt(w int) (string, int) {
	return m.fieldLine(m.text.prompt+" ", string(m.text.buf), w)
}

// fieldLine is a text field on the prompt row: the lead, then as much of
// the end of typed as fits in w with one cell kept for the cursor, and the
// column of that cell (the row starts with one space). A lead that would
// leave less than a short word of room is cut to its first word ("Filter:"),
// as the question it shortens is on the key line and in help. Without the
// terminal's cursor a "_" marks the cell.
func (m *dashModel) fieldLine(lead, typed string, w int) (string, int) {
	if textCells(lead) > w-2-12 {
		if i := strings.IndexAny(lead, " :"); i > 0 {
			lead = lead[:i] + ": "
		}
	}
	room := max(w-2-textCells(lead)-1, 1)
	text := tailCells([]rune(term.Clean(typed)), room)
	line := lead + string(text)
	caret := 1 + textCells(line)
	if !m.nativeCursor {
		line += "_"
	}
	return line, caret
}

func (m *dashModel) menuKey(k dashKey) *app.DashAction {
	n := len(m.menu.items)
	switch k.code {
	case keyTab, keyBackTab:
		if m.menu.back == modeLaunch || m.menu.tone != dialogNone {
			return nil
		}
		return m.tab(k)
	case keyEsc:
		m.mode = m.menu.back
		if m.menu.esc != nil {
			return m.menu.esc()
		}
	case keyPgUp, keyPgDn, keyHome, keyEnd:
		if page := m.menu.infoPage; page > 0 {
			switch k.code {
			case keyPgUp:
				m.menu.infoTop = max(0, m.menu.infoTop-page)
			case keyPgDn:
				m.menu.infoTop += page
			case keyHome:
				m.menu.infoTop = 0
			default:
				m.menu.infoTop = 1 << 20 // the drawing stops at the end
			}
			return nil
		}
		fallthrough
	case keyUp, keyDown:
		moveSel(&m.menu.sel, n, k.code)
		if m.menu.hover != nil {
			m.menu.hover(m.menu.sel)
		}
	case keyEnter:
		if len(m.menu.info) > 0 && !m.menu.infoSeen && m.menu.sel > 0 {
			m.menu.infoTop = m.menu.infoNext // from the first line not shown
			m.say("Every change must be shown first. Showing the lines not seen yet", true)
			return nil
		}
		if m.menu.sel >= 0 && m.menu.sel < n {
			i := m.menu.sel
			m.mode = m.menu.back
			return m.menu.done(i)
		}
	case keyRune:
		switch k.r {
		case 'q':
			return m.menuKey(dashKey{code: keyEsc})
		case 'j':
			return m.menuKey(dashKey{code: keyDown})
		case 'k':
			return m.menuKey(dashKey{code: keyUp})
		}
	}
	return nil
}

func (m *dashModel) menuScreen(w, room int) []string {
	head := m.fit([]seg{{" " + m.menu.title, term.AnsiDim}}, w, false, "")
	cols := []tcol{{head: "CHOICE"}, {head: "DESCRIPTION", last: true}}
	grouped := false
	for _, it := range m.menu.items {
		grouped = grouped || it.group != ""
	}
	if grouped {
		cols = []tcol{{head: "GROUP"}, {head: "ACTION"}, {head: "KEY"}, {head: "DESCRIPTION", last: true}}
	}
	var rows [][]tcell
	for i, it := range m.menu.items {
		if grouped {
			g := it.group
			if i > 0 && m.menu.items[i-1].group == g {
				g = "" // the group is named once
			}
			label := term.AnsiBold
			if it.danger {
				label = term.AnsiRed // cannot be undone
			}
			rows = append(rows, []tcell{{g, term.AnsiBrightBlue}, {it.label, label}, {it.key, term.AnsiBold + term.AnsiBrightCyan}, {it.note, ""}})
			continue
		}
		rows = append(rows, []tcell{{it.label, term.AnsiBold}, {it.note, ""}})
	}
	lines := []string{head, ""}
	if len(m.menu.info) > 0 {
		var info []string
		var entry []int // the entry of info that each line shows
		add := m.pageAdder(w, &info)
		for i, text := range m.menu.info {
			style := term.AnsiYellow
			if i < len(m.menu.infoRoles) {
				style = infoRoleStyle(m.menu.infoRoles[i])
			}
			add(term.Clean(text), style)
			for len(entry) < len(info) {
				entry = append(entry, i)
			}
		}
		// The choices keep their room: the text scrolls above them. In a
		// short window the blank lines around the text go first.
		avail := room - len(lines) - 1 - (2 + len(rows))
		tight := len(info) > avail && avail < 3
		if tight {
			lines = lines[:1]
			avail = room - len(lines) - (2 + len(rows))
		}
		mu := &m.menu
		if len(info) <= avail {
			mu.infoPage, mu.infoTop = 0, 0
			lines = append(lines, info...)
			mu.markShown(w, entry, 0, len(info))
		} else {
			mu.infoPage = max(avail-1, 1) // a line says where the window is
			mu.infoTop = min(max(mu.infoTop, 0), len(info)-mu.infoPage)
			end := mu.infoTop + mu.infoPage
			mu.markShown(w, entry, mu.infoTop, end)
			lines = append(lines, info[mu.infoTop:end]...)
			note := fmt.Sprintf(" Lines %d to %d of %d", mu.infoTop+1, end, len(info))
			switch {
			case end < len(info):
				note += ". PgDn shows more"
			case !mu.infoSeen:
				note += ". PgUp shows lines not seen yet"
			}
			lines = append(lines, m.fit([]seg{{note, term.AnsiDim}}, w, false, ""))
		}
		if !tight {
			lines = append(lines, "")
		}
	}
	return append(lines, m.table(cols, rows, m.menu.sel, w, max(1, room-len(lines)))...)
}

// markShown counts the wrapped lines top to end of the info as seen. entry
// names the entry each line shows. An entry is seen once every one of its
// lines was on the screen at one width: jumping past lines does not count
// them, and a new width counts again the entries not yet seen whole.
func (mu *menuState) markShown(w int, entry []int, top, end int) {
	if len(mu.infoDone) != len(mu.info) {
		mu.infoDone = make([]bool, len(mu.info))
	}
	if mu.infoShown == nil || w != mu.infoWidth {
		mu.infoWidth, mu.infoShown = w, map[int]bool{}
	}
	for i := top; i < end; i++ {
		mu.infoShown[i] = true
	}
	whole := make([]bool, len(mu.info))
	for e := range whole {
		whole[e] = true
	}
	for i, e := range entry {
		whole[e] = whole[e] && mu.infoShown[i]
	}
	mu.infoSeen, mu.infoNext = true, 0
	for e := range whole {
		mu.infoDone[e] = mu.infoDone[e] || whole[e]
		mu.infoSeen = mu.infoSeen && mu.infoDone[e]
	}
	for i, e := range entry {
		if !mu.infoDone[e] && !mu.infoShown[i] {
			mu.infoNext = i
			break
		}
	}
}

// policyNew asks for a file name, then how much internet access the policy
// gives. The file's name, without .json, is the hostname written in it.
func (m *dashModel) policyNew(back dashMode) *app.DashAction {
	if !m.mayChange() {
		return nil
	}
	m.askText("File name of the new policy (also its hostname):", back, func(typed string) *app.DashAction {
		file, why := safePolicyFile(typed)
		name := strings.TrimSuffix(file, ".json")
		switch {
		case why != "":
			m.say(why, true)
			return nil
		case !policy.ValidName(name):
			m.say("The file name without .json is the hostname in the file: 1 to 63 characters, a-z, 0-9 and '-', starting with a letter", true)
			return nil
		case m.fileTaken(file, ""):
			m.say("A file named "+file+" exists. Choose another name", true)
			return nil
		}
		var items []menuItem
		for _, c := range app.NetworkChoices {
			items = append(items, menuItem{label: c.Label, note: c.Note})
		}
		m.askMenu("Internet access for "+term.Clean(file)+" (hostname "+term.Clean(name)+" in the file). Edit changes it later.", items, 0, back, func(i int) *app.DashAction {
			c := app.NetworkChoices[i]
			if !c.Hosts {
				return m.writeNewPolicy(name, c.ID, nil)
			}
			m.askText(app.HostsPrompt, back, func(s string) *app.DashAction {
				return m.writeNewPolicy(name, c.ID, strings.Fields(s))
			})
			return nil
		})
		return nil
	})
	return nil
}

func (m *dashModel) writeNewPolicy(name, choice string, hosts []string) *app.DashAction {
	p, err := app.ChoicePolicy(name, choice, hosts, 2, 1024, 0)
	if err != nil {
		m.say(err.Error(), true)
		return nil
	}
	data, err := app.MarshalPolicy(p)
	if err != nil {
		m.say(err.Error(), true)
		return nil
	}
	return m.start(&app.DashAction{Req: helperipc.Request{Op: opPolicyWrite}, Argv: []string{name + ".json", string(data), ""},
		Busy: "creating " + term.Clean(name) + ".json", Done: "Created", Local: true})
}

// policyCopy asks for a file name, then saves the same bytes under it. The
// hostname in the file stays: applying either file to a VM gives it the
// VM's own hostname.
func (m *dashModel) policyCopy(f app.PolFile, back dashMode) *app.DashAction {
	if !m.mayChange() {
		return nil
	}
	switch {
	case f.Unread != "":
		m.say("This file cannot be read: "+term.Clean(f.Unread), true)
		return nil
	case f.Pol == nil:
		m.say("Fix the problems in this file first", true)
		return nil
	}
	m.askText("File name of the copy:", back, func(typed string) *app.DashAction {
		file, why := safePolicyFile(typed)
		switch {
		case why != "":
			m.say(why, true)
			return nil
		case m.fileTaken(file, f.Dir):
			m.say("A file named "+file+" exists in that directory. Choose another name", true)
			return nil
		}
		return m.start(&app.DashAction{Req: helperipc.Request{Op: opPolicyWrite}, Argv: []string{file, string(f.Text), filepath.Dir(f.Path)},
			Busy: "copying " + term.Clean(f.File), Done: "Copied " + term.Clean(f.File) + " to", Local: true})
	})
	return nil
}

// runPolicyWrite writes a new policy file (argv: file name, content, a
// directory to try first) into the first policy directory that takes it, and
// returns the path. It never replaces a file.
func runPolicyWrite(argv []string) (string, error) {
	if len(argv) != 3 || strings.ContainsAny(argv[0], "/\x00") || !strings.HasSuffix(argv[0], ".json") {
		return "", errors.New("The policy was not written")
	}
	dirs := app.PolicyDirs()
	if argv[2] != "" {
		dirs = append([]string{argv[2]}, dirs...)
	}
	var last error
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			last = err
			continue
		}
		path := filepath.Join(d, argv[0])
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf("The file %s exists", path)
		}
		if err != nil {
			last = err
			continue
		}
		_, werr := f.Write([]byte(argv[1]))
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			os.Remove(path)
			return "", werr
		}
		return path, nil
	}
	if last == nil {
		last = errors.New("no policy directory")
	}
	return "", fmt.Errorf("Cannot write to a policy directory: %v", last)
}
