package dashboard

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// The Policy Files section of the Access screen: the policy files you can use
// (the same directories as `scuro create -from NAME`) and whether each is
// valid. A row is a file: its name, the hostname written in it and its
// directory. A file says nothing about which VMs use it: applying copies its
// settings into one VM's own policy, and a later edit of the file changes
// no VM. Opening one shows it in plain words. Apply to VM (policy_apply.go)
// compares it with a VM the user chooses and applies it after a review.

// Local operations of this screen.
const (
	opPolicyScan = "dashboard-policies"    // read the policy files and ask for the policies in force
	opPolicyEdit = "dashboard-policy-edit" // open a file in $EDITOR
)

// policyEntries flattens the plain-words description of p into one line per
// rule ("internet: api.example.com, port 443: full access"), so two policies
// can be compared rule by rule.
func policyEntries(p *policy.Policy) []string {
	var out []string
	for _, r := range app.PolicyRows(p) {
		for _, l := range r.Lines {
			out = append(out, r.Label+": "+l)
		}
	}
	return out
}

// diffLine is one difference between two policies.
type diffLine struct {
	Sign  string // "+" added, "-" removed
	Text  string
	Loose bool // switches a protection off or stops requiring it
}

// diffPolicies lists what changes from old to p, rule by rule, in plain words.
func diffPolicies(old, p *policy.Policy) []diffLine {
	count := func(l []string) map[string]int {
		m := map[string]int{}
		for _, x := range l {
			m[x]++
		}
		return m
	}
	a, b := policyEntries(old), policyEntries(p)
	ca, cb := count(a), count(b)
	var out []diffLine
	for _, x := range a {
		if cb[x] > 0 {
			cb[x]--
			continue
		}
		out = append(out, diffLine{Sign: "-", Text: x, Loose: strings.HasPrefix(x, "Required:")})
	}
	for _, x := range b {
		if ca[x] > 0 {
			ca[x]--
			continue
		}
		out = append(out, diffLine{Sign: "+", Text: x, Loose: strings.HasPrefix(x, "Turned Off:")})
	}
	if len(out) == 0 && !reflect.DeepEqual(old, p) {
		// A setting the plain-words view does not show still differs; never
		// report "no changes" for two policies that are not the same.
		out = append(out, diffLine{Sign: "~", Text: "Other settings"})
	}
	return out
}

// wrapText breaks s into lines of at most width characters at spaces.
func wrapText(s string, width int) []string {
	width = max(width, 10)
	var out []string
	line := ""
	for _, w := range strings.Fields(s) {
		// A word longer than a line (a long host name) is split, so no
		// part of it is cut off.
		for r := []rune(w); len(r) > width; r = []rune(w) {
			if line != "" {
				out = append(out, line)
				line = ""
			}
			out = append(out, string(r[:width]))
			w = string(r[width:])
		}
		if line != "" && len([]rune(line))+1+len([]rune(w)) > width {
			out = append(out, line)
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += w
	}
	if line != "" {
		out = append(out, line)
	}
	return out
}

// policiesScreen draws the list of policy files: one row per file, with the
// selected file's whole path under the list.
func (m *dashModel) policiesScreen(w, room int) []string {
	say := func(s, style string) []string { return []string{m.fit([]seg{{" " + s, style}}, w, false, "")} }
	if m.polErr != "" {
		return say(m.polErr, term.AnsiRed)
	}
	if !m.polLoaded {
		return say(m.loading(), "")
	}
	if len(m.polFiles) == 0 && len(m.polIssues) > 0 {
		return say(m.polIssues[0], term.AnsiYellow)
	}
	if len(m.polFiles) == 0 {
		msg := "No policy files found."
		if !m.readOnly {
			msg += " Press n to create one."
		}
		return say(msg, term.AnsiDim)
	}
	var out []string
	for _, note := range []string{firstOf(m.polIssues), m.polVMErr} {
		if note != "" && room > 4 {
			// The list is not every file, or no VM can be chosen: say why,
			// above it.
			out = append(out, say(note, term.AnsiYellow)...)
			room--
		}
	}
	cols := []tcol{{head: "POLICY FILE", mid: true}, {head: "CHECK"}, {head: "HOSTNAME IN FILE", drop: 2}, {head: "DIRECTORY", drop: 1, last: true}}
	var rows [][]tcell
	for _, f := range m.polFiles {
		check, style, host := "Valid", term.AnsiGreen, "-"
		switch {
		case f.Unread != "":
			check, style = "Unreadable", term.AnsiRed
		case f.Pol == nil:
			check, style = fmt.Sprintf("Invalid (%d %s)", len(f.Problems), term.Plural(len(f.Problems), "problem", "problems")), term.AnsiRed
		default:
			host = f.Pol.Name
		}
		rows = append(rows, []tcell{{m.fileTag(f), term.AnsiBold}, {check, style}, {host, ""}, {f.Dir + " (" + fileOrigin(f) + ")", term.AnsiDim}})
	}
	var foot []string
	if f, ok := m.pickedPolicy(); ok && room > 6 {
		hint := "Editing this file changes no VM. Apply to VM compares it with a VM you choose first."
		if m.readOnly {
			hint = "Editing this file changes no VM. Compare With VM shows how it differs from a VM's policy."
		}
		foot = append(foot, "")
		for _, l := range wrapText(term.Clean(app.HomeShort(f.Path)), w-2) {
			foot = append(foot, m.fit([]seg{{" " + l, ""}}, w, false, ""))
		}
		for _, l := range wrapText(hint, w-2) {
			foot = append(foot, m.fit([]seg{{" " + l, term.AnsiDim}}, w, false, ""))
		}
		if len(foot) > room-4 {
			foot = nil
		}
	}
	out = append(out, m.table(cols, rows, m.polSel, w, room-len(foot))...)
	if len(foot) > 0 {
		for len(out) < room-len(foot) {
			out = append(out, "")
		}
		out = append(out, foot...)
	}
	return out
}

func firstOf(l []string) string {
	if len(l) == 0 {
		return ""
	}
	return l[0]
}

// policyPage draws one policy file: its problems, or its path, the hostname
// written in it, its rules in plain words and its routes checked against the
// other files. It compares the file with no VM.
func (m *dashModel) policyPage(w, room int) []string {
	f, ok := m.pickedPolicy()
	if !ok {
		return []string{m.fit([]seg{{" No policy selected", term.AnsiDim}}, w, false, "")}
	}
	var all []string
	add := m.pageAdder(w, &all)
	all = append(all, m.titleLine("POLICY FILE "+term.Clean(m.fileTag(f)), "", w), "")
	const lw = 12
	kv := func(k, v string) {
		label := k
		for _, part := range wrapText(term.Clean(v), w-3-lw) {
			all = append(all, m.fit([]seg{{"  " + label + strings.Repeat(" ", lw-len(label)), term.AnsiDim}, {part, ""}}, w, false, ""))
			label = ""
		}
	}
	kv("Path", app.HomeShort(f.Path))
	kv("Origin", fileOrigin(f))
	if f.Pol == nil {
		all = append(all, "")
		if f.Unread != "" {
			add("This file cannot be read: "+term.Clean(f.Unread), term.AnsiYellow)
			return m.scrolled(all, room)
		}
		add("This file cannot be used until these problems are fixed:", term.AnsiYellow)
		for _, p := range f.Problems {
			add("  "+term.Clean(p), "")
		}
		return m.scrolled(all, room)
	}
	kv("Hostname", f.Pol.Name+" in the file. Any VM can use it: it gets its own hostname")
	all = append(all, "")
	m.policyRows(f.Pol, w, &all)
	if rc := m.policyRouteChecks(f); len(rc.rows) > 0 {
		all = append(all, "")
		add("Routes between policy files (the files only, not running VMs):", term.AnsiBold)
		m.routeCheckRows(rc, w, &all)
	}
	all = append(all, "")
	if m.readOnly {
		add("Editing this file changes no VM. Press a to compare it with a VM.", term.AnsiDim)
	} else {
		add("Editing this file changes no VM. Press a to choose a VM, review the changes and apply them.", term.AnsiDim)
	}
	return m.scrolled(all, room)
}

// routeCheckRows adds route checks to the page lines in all: the status in
// the label column, then the route, the reason, the file of the other end
// and the change that fixes it.
func (m *dashModel) routeCheckRows(rc routeChecks, w int, all *[]string) {
	const lw = 12 // as in policyRows
	for _, r := range rc.rows {
		note := r.Note
		if note == "" {
			note = r.LocalText()
		}
		lines := []seg{{fmt.Sprintf("%s → %s, port %d", r.From, r.To, r.Port), ""}}
		if note != "" {
			lines = append(lines, seg{note, term.AnsiDim})
		}
		other := r.To
		if r.To == rc.me {
			other = r.From
		}
		if path, ok := rc.with[other]; ok {
			lines = append(lines, seg{"Checked with " + path, term.AnsiDim})
		}
		if r.Fix != "" {
			lines = append(lines, seg{"In " + r.FixFile + ", " + term.LowerFirst(r.Fix), ""})
		}
		label, style := r.Status, app.RouteStyle(r.Status)
		for _, l := range lines {
			for _, part := range wrapText(term.Clean(l.s), w-3-lw) {
				*all = append(*all, m.fit([]seg{{"  " + label + strings.Repeat(" ", lw-len(label)), style}, {part, l.style}}, w, false, ""))
				label = ""
			}
		}
	}
}

// routeChecks are the routes of one policy file, checked against the files
// of the VMs at their other ends.
type routeChecks struct {
	me   string            // the VM the file is for
	rows []app.RouteCheck  // only routes that start or end at me
	with map[string]string // the file used for each other VM
}

// otherEnd is the policy file chosen for the VM at the other end of a route.
type otherEnd struct {
	file    app.PolFile
	ok      bool     // file is the one to check with
	several []string // the files that name the VM, when none is chosen
	why     string   // why the file that the command line uses cannot be checked
}

// policyFileFor finds the policy file of the VM name, as `scuro create -from`
// finds it: NAME.json in the first directory that has it (m.polFirst, found
// at the scan). When that file cannot be read, is not valid, is for another
// VM or is not in the list, it is not replaced by another file: why says
// what is wrong with it. Only when no directory has NAME.json is the one
// valid file that names the VM used. Several such files are left unchosen.
func (m *dashModel) policyFileFor(name string, skip app.PolFile) otherEnd {
	if path, ok := m.polFirst[name]; ok {
		for _, o := range m.polFiles {
			if o.Path != path {
				continue
			}
			switch {
			case o.Unread != "":
				return otherEnd{why: shownFile(o) + " cannot be read: " + o.Unread}
			case o.Pol == nil:
				return otherEnd{why: shownFile(o) + " is not a valid policy"}
			case o.Pol.Name != name:
				return otherEnd{why: shownFile(o) + " is the policy of " + o.Pol.Name + ", not of " + name}
			}
			return otherEnd{file: o, ok: true}
		}
		return otherEnd{why: app.HomeShort(path) + " is not among the policy files read"}
	}
	var named []app.PolFile
	for _, o := range m.polFiles {
		if o.Path != skip.Path && o.Pol != nil && o.Pol.Name == name {
			named = append(named, o)
		}
	}
	if len(named) == 1 {
		return otherEnd{file: named[0], ok: true}
	}
	var e otherEnd
	for _, o := range named {
		e.several = append(e.several, shownFile(o))
	}
	return e
}

// shownFile is the path of a policy file as the page shows it.
func shownFile(o app.PolFile) string { return o.Dir + "/" + o.File }

// policyRouteChecks checks the routes of file f against the policy files of
// the VMs at their other ends: the VMs that f routes to or lets in, and the
// VMs whose files route to f's VM. Each other VM gets one file
// (policyFileFor). When several files name it and none is NAME.json, its
// routes are Ambiguous: no file is chosen for the user.
func (m *dashModel) policyRouteChecks(f app.PolFile) routeChecks {
	rc := routeChecks{with: map[string]string{}}
	if f.Pol == nil {
		return rc
	}
	rc.me = f.Pol.Name
	names := map[string]bool{}
	for _, r := range f.Pol.Network.Routes {
		names[r.To] = true
	}
	for _, l := range f.Pol.Network.Listen {
		for _, from := range l.From {
			if from != policy.PeerHost && !strings.Contains(from, "/") {
				names[from] = true
			}
		}
	}
	for _, o := range m.polFiles {
		if o.Pol == nil || o.Path == f.Path {
			continue
		}
		for _, r := range o.Pol.Network.Routes {
			if r.To == rc.me {
				names[o.Pol.Name] = true
			}
		}
	}
	delete(names, rc.me)
	// A change names the file only: "Checked with" gives the whole path.
	ends := []app.PolicyEnd{{VM: rc.me, File: f.File, Pol: f.Pol}}
	unclear := map[string][]string{}
	unusable := map[string]string{}
	for name := range names {
		e := m.policyFileFor(name, f)
		switch {
		case e.ok:
			ends = append(ends, app.PolicyEnd{VM: name, File: e.file.File, Pol: e.file.Pol})
			rc.with[name] = shownFile(e.file)
		case e.why != "":
			unusable[name] = e.why
		case len(e.several) > 1:
			unclear[name] = e.several
		}
	}
	for _, r := range app.CheckRoutes(ends) {
		if r.From != rc.me && r.To != rc.me {
			continue
		}
		other := r.To
		if r.To == rc.me {
			other = r.From
		}
		if why, ok := unusable[other]; ok {
			// The other end is not checked, so nothing is agreed or fixed.
			r.Status, r.Fix, r.FixFile, r.Note = app.CheckUnknown, "", "", why
		} else if files, ok := unclear[other]; ok {
			r.Status, r.Fix, r.FixFile = app.CheckAmbiguous, "", ""
			r.Note = "Several files name " + other + ": " + strings.Join(files, ", ")
		} else if r.Status == app.CheckUnknown {
			r.Note = "No policy file names " + other
		}
		rc.rows = append(rc.rows, r)
	}
	return rc
}

// pageAdder returns a function that adds a text to the page lines in all,
// wrapped to the width w and indented as the text is.
func (m *dashModel) pageAdder(w int, all *[]string) func(s, style string) {
	return func(s, style string) {
		indent := strings.Repeat(" ", len(s)-len(strings.TrimLeft(s, " ")))
		for i, l := range wrapText(strings.TrimLeft(s, " "), w-2-len(indent)) {
			if i > 0 {
				l = "  " + l
			}
			*all = append(*all, m.fit([]seg{{" " + indent + l, style}}, w, false, ""))
		}
		if strings.TrimSpace(s) == "" {
			*all = append(*all, "")
		}
	}
}

// policyRows adds what policy p allows, in plain words, to the page lines in
// all: the rows of `scuro policy show`.
func (m *dashModel) policyRows(p *policy.Policy, w int, all *[]string) {
	const lw = 12 // the label column, as in `scuro policy show`
	for _, r := range app.PolicyRows(p) {
		style := ""
		if r.Label == "Turned Off" {
			style = term.AnsiYellow
		}
		for i, l := range r.Lines {
			label := r.Label
			if i > 0 {
				label = ""
			}
			// A long value wraps under itself: a narrow view keeps the
			// access level, the ports and the whole destination.
			for j, part := range wrapText(term.Clean(l), w-3-lw) {
				if j > 0 {
					label = ""
				}
				*all = append(*all, m.fit([]seg{{"  " + label + strings.Repeat(" ", lw-len(label)), term.AnsiDim}, {part, style}}, w, false, ""))
			}
		}
	}
}

// scrolled shows room lines of all, from the page's scroll position.
func (m *dashModel) scrolled(all []string, room int) []string {
	return m.pageWindow(all, room, m.w, &m.polTop)
}

func (m *dashModel) pickedPolicy() (app.PolFile, bool) {
	if m.polSel < 0 || m.polSel >= len(m.polFiles) {
		return app.PolFile{}, false
	}
	return m.polFiles[m.polSel], true
}

// setPolicies replaces the files and the policies in force, keeping the
// selection on the same file.
func (m *dashModel) setPolicies(files []app.PolFile, live []helperipc.VMPolicy) {
	var keep string
	if f, ok := m.pickedPolicy(); ok {
		keep = f.Path
	}
	if m.polWant != "" {
		keep, m.polWant = m.polWant, "" // a file just made or copied
	}
	m.polFiles, m.polLive, m.polLoaded, m.polErr = files, live, true, ""
	m.polSel, _ = reselect(keysOf(files, func(f app.PolFile) string { return f.Path }), keep, m.polSel)
}

// policiesKey handles keys on the list of files.
func (m *dashModel) policiesKey(k dashKey) *app.DashAction {
	n := len(m.polFiles)
	k, handled, act := m.globalKey(k)
	if handled {
		return act
	}
	switch k.code {
	case keyUp, keyDown, keyPgUp, keyPgDn, keyHome, keyEnd:
		moveSel(&m.polSel, n, k.code)
	case keyEnter:
		if _, ok := m.pickedPolicy(); ok {
			m.mode, m.polTop = modePolicy, 0
		}
	case keyRune:
		if k.r == 'n' {
			return m.policyNew(modePolicies)
		}
		if f, ok := m.pickedPolicy(); ok {
			return m.policyFileKey(k.r, f, modePolicies)
		}
	}
	return nil
}

// policyFileKey is a key on a file, from the list or from its page.
func (m *dashModel) policyFileKey(r rune, f app.PolFile, back dashMode) *app.DashAction {
	switch r {
	case 'a':
		return m.applyFromFile(f, back, -1)
	case 'e':
		return m.policyEdit(f, back)
	case 'c':
		return m.policyCopy(f, back)
	case 'r':
		return m.newVMFromPolicy(f, back)
	}
	return nil
}

// policyKey handles keys on one policy's page.
func (m *dashModel) policyKey(k dashKey) *app.DashAction {
	f, ok := m.pickedPolicy()
	if !ok {
		m.mode = modePolicies
		return nil
	}
	switch k.code {
	case keyTab, keyBackTab:
		return m.tab(k)
	case keyEsc, keyEnter:
		m.mode = modePolicies
	case keyUp:
		m.polSel, m.polTop = max(m.polSel-1, 0), 0
	case keyDown:
		m.polSel, m.polTop = max(min(m.polSel+1, len(m.polFiles)-1), 0), 0
	case keyPgUp:
		m.polTop = max(m.polTop-10, 0)
	case keyPgDn:
		m.polTop += 10
	case keyHome:
		m.polTop = 0
	case keyRune:
		switch k.r {
		case 'q':
			m.mode = modePolicies
		case 'j':
			return m.policyKey(dashKey{code: keyDown})
		case 'k':
			return m.policyKey(dashKey{code: keyUp})
		case '?', 'h':
			m.openHelp(modePolicy)
		default:
			return m.policyFileKey(k.r, f, modePolicy)
		}
	}
	return nil
}

// fileOrigin says where a policy file comes from, and whether this account
// can change it: "System, Read-Only", "Personal", "Custom".
func fileOrigin(f app.PolFile) string {
	origin := "Custom"
	switch filepath.Dir(f.Path) {
	case app.SystemPolicyDir:
		origin = "System"
	case personalPolicyDir():
		origin = "Personal"
	}
	if !f.Writable {
		origin += ", Read-Only"
	}
	return origin
}

// personalPolicyDir is this account's own directory of policy files.
func personalPolicyDir() string {
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".config", "scuro", "policies")
	}
	return ""
}

// personalCopyName is a file name for a personal copy of file that no
// listed file of the personal directory has: the same name, else name-copy,
// name-copy-2 and so on. The write itself never replaces a file either.
func (m *dashModel) personalCopyName(file string) string {
	dir := app.HomeShort(personalPolicyDir())
	base := strings.TrimSuffix(file, ".json")
	name := file
	for n := 1; m.fileTaken(name, dir) && n < 100; n++ {
		name = base + "-copy.json"
		if n > 1 {
			name = fmt.Sprintf("%s-copy-%d.json", base, n)
		}
	}
	return name
}

// readOnlyFile is e on a file this account cannot change: what can be done
// instead, Back first.
func (m *dashModel) readOnlyFile(f app.PolFile, back dashMode) *app.DashAction {
	dir := personalPolicyDir()
	copyName := m.personalCopyName(f.File)
	info := []string{
		"File: " + app.HomeShort(f.Path),
		"Origin: " + fileOrigin(f),
		"This account cannot change this file. A personal copy can be changed, and applied to VMs from Policy Files.",
	}
	items := []menuItem{{label: "Back", note: "Change Nothing"}, {label: "View VM Rules", note: "What Each VM Can Do Now"}}
	if f.Pol != nil && dir != "" {
		info = append(info, "Personal copy: "+app.HomeShort(filepath.Join(dir, copyName)))
		items = append(items,
			menuItem{label: "Make Personal Copy", note: "The Original Stays As It Is"},
			menuItem{label: "Make Copy and Edit", note: "Copy to Personal Directory and Open in Editor"},
		)
	}
	m.askMenuInfo("Read-Only Policy File", info, items, 0, back, func(i int) *app.DashAction {
		switch i {
		case 1:
			return m.openVMRules("")
		case 2:
			if !m.mayChange() {
				return nil
			}
			m.polEditAfterWrite = false
			return m.start(&app.DashAction{Req: helperipc.Request{Op: opPolicyWrite}, Argv: []string{copyName, string(f.Text), dir},
				Busy: "copying " + term.Clean(f.File), Done: "Copied " + term.Clean(f.File) + " to", Local: true})
		case 3:
			if !m.mayChange() {
				return nil
			}
			m.polEditAfterWrite = true
			return m.start(&app.DashAction{Req: helperipc.Request{Op: opPolicyWrite}, Argv: []string{copyName, string(f.Text), dir},
				Busy: "copying " + term.Clean(f.File), Done: "Copied " + term.Clean(f.File) + " to", Local: true})
		}
		return nil
	})
	return nil
}

// policyEdit opens the file in $EDITOR. A file this account cannot change
// offers a personal copy instead.
func (m *dashModel) policyEdit(f app.PolFile, back dashMode) *app.DashAction {
	if !m.mayChange() {
		return nil
	}
	if !f.Writable {
		return m.readOnlyFile(f, back)
	}
	return &app.DashAction{Req: helperipc.Request{Op: opPolicyEdit}, Argv: []string{f.Path}, Local: true,
		Busy: "editing " + f.File, Done: "Saved " + f.File}
}

// editorCommand finds the editor: $VISUAL, then $EDITOR, then nano or vi.
func editorCommand(path string) (*exec.Cmd, error) {
	for _, e := range []string{os.Getenv("VISUAL"), os.Getenv("EDITOR")} {
		if f := strings.Fields(e); len(f) > 0 {
			if p, err := exec.LookPath(f[0]); err == nil {
				return exec.Command(p, append(f[1:], path)...), nil
			}
		}
	}
	for _, e := range []string{"nano", "vi"} {
		if p, err := exec.LookPath(e); err == nil {
			return exec.Command(p, path), nil
		}
	}
	return nil, errors.New("No text editor found. Set EDITOR")
}

// runPolicyEdit opens path in the editor on the real terminal, and says
// whether the file's bytes changed.
func runPolicyEdit(path string) (bool, error) {
	cmd, err := editorCommand(path)
	if err != nil {
		return false, err
	}
	before, rerr := os.ReadFile(path)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return false, errors.New("The editor stopped with an error")
	}
	after, aerr := os.ReadFile(path)
	return rerr != nil || aerr != nil || !bytes.Equal(before, after), nil
}
