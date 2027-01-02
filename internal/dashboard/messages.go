package dashboard

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// Activity: what this dashboard did and saw this session, newest last. The
// line at the bottom fades after a few seconds, so an error that arrives while
// you look elsewhere would be lost; everything said there is kept here too.
//
// One record per finished action (its target and, for Save and Start, each
// step's outcome), per change seen between two reads (a VM's state, an
// Attention item that appeared or cleared, a report that failed or came
// back), and per other message of the bottom line. A record repeated straight
// after itself is kept once, with how many times. A change seen between two
// reads is attributed to no one, and its time is the time of the read that
// saw it: a VM can change twice between reads. Records live in memory for
// this session only, hold only the sanitized text the dashboard showed, and
// are never written to disk.

const maxMessages = 100

// Kinds of record.
const (
	recMessage = iota
	recAction
	recChange
)

// Results of a record.
const (
	resCompleted = "Completed"
	resPartial   = "Partial"
	resFailed    = "Failed"
	resUnknown   = "Unknown"
	resObserved  = "Observed"
	resCleared   = "Cleared"
	resMessage   = "Message"
	resError     = "Error"
	resSkipped   = "Skipped" // a step not taken, as one before it failed
)

// recStep is one step of an action of several: its name, result and why.
type recStep struct{ name, result, why string }

// message is one record of Activity.
type message struct {
	id        int
	first, at time.Time // first and last time; n how many times
	n         int
	kind      int
	result    string
	target    string // as shown: "Web (web)", "Image old", "Inventory"
	vm        string // the VM's hostname, when the target is one
	def, inst string // that VM's definition and instance at the time, when known
	text      string
	was       string // what a cleared item said before
	err       bool
	steps     []recStep
	details   [][2]string // optional structured key-value details (e.g. vault verification)
	projects  []string    // the projects the target belonged to at the time, or that the action named
	hostWide  bool        // about the whole host: shown in every project selection
}

// vmOps are the requests whose Name is a VM's hostname. Only their records
// name a VM: a secret, vault or image can share a VM's name and is not it.
var vmOps = map[string]bool{
	helperipc.OpStart: true, helperipc.OpStop: true, helperipc.OpStartSaved: true, helperipc.OpCreate: true,
	helperipc.OpApply: true, helperipc.OpAllowRead: true, helperipc.OpRemove: true, helperipc.OpPause: true, helperipc.OpResume: true,
	helperipc.OpLabel: true, helperipc.OpHostname: true, helperipc.OpClone: true, opAttest: true,
	opNewVM: true, opNewVMStart: true, opRouteApply: true,
}

// secretOps change a secret. Their records keep no name, only what was done.
var secretOps = map[string]bool{helperipc.OpSecretSetTyped: true, helperipc.OpSecretRemove: true, helperipc.OpSecretReset: true}

// remember records a message of the bottom line. The first one an action's
// result gives is the action's record: its result, target and steps.
func (m *dashModel) remember(text string, role statusRole) {
	if text == "" {
		return
	}
	rec := message{kind: recMessage, result: resMessage, text: text, err: role == roleErr}
	if rec.err {
		rec.result = resError
	}
	if f := m.finishing; f != nil {
		m.finishing = nil // one record per action
		rec.kind, rec.result, rec.steps = recAction, actionOutcome(f, role), f.steps
		m.actionTarget(&rec, f)
		if secretOps[f.act.Req.Op] {
			rec.text = secretText(f.act.Req.Op, rec.result)
		}
		if f.act.Req.Op == opVaultVerify {
			rec.details = vaultVerifyActivityDetails(f.vaultVerify, f.err)
		}
	}
	m.record(rec)
}

// actionOutcome is the result of a finished action, from what the daemon
// answered rather than from how the message reads: a refusal or a request
// that was never sent failed; a request sent with no answer may have been
// carried out, so its outcome is not known.
func actionOutcome(r *dashResult, role statusRole) string {
	switch {
	case len(r.steps) > 0:
		return stepsResult(r.steps)
	case r.err != nil && (!r.act.Local || errors.As(r.err, new(errNoReply))) && unanswered(r.err):
		return resUnknown
	case r.err != nil, r.resp != nil && r.resp.Error != "", role == roleErr:
		return resFailed
	case role == roleWarn:
		return resPartial
	}
	return resCompleted
}

// noReplyText says that a request was sent and no answer came: whether it
// was carried out is not known, so it is checked before it is sent again.
func noReplyText(op string, err error) string {
	where := "Refresh the affected view and check the result"
	switch {
	case vmOps[op]:
		where = "Check Machines"
	case secretOps[op]:
		where = "Check Secrets"
	}
	return "No reply. The change may have taken effect. " + where + " before trying again. " + term.Clean(term.ErrText(err))
}

// secretText is what Activity keeps of a change of a secret.
func secretText(op, result string) string {
	verb, done := "Saved", "saved"
	switch op {
	case helperipc.OpSecretRemove:
		verb, done = "Removed", "removed"
	case helperipc.OpSecretReset:
		return map[bool]string{true: "Reset the secrets", false: "The secrets were not reset"}[result == resCompleted || result == resPartial]
	}
	switch result {
	case resCompleted, resPartial:
		return verb + " a secret"
	case resUnknown:
		return "Whether a secret was " + done + " is not known. Check Secrets before trying again"
	}
	return "A secret was not " + done
}

// stepsResult is the outcome of an action of several steps: Unknown when a
// step's outcome is not known, Completed when every step was, Failed when
// none was, else Partial.
func stepsResult(steps []recStep) string {
	done := 0
	for _, s := range steps {
		switch s.result {
		case resUnknown:
			return resUnknown
		case resCompleted:
			done++
		}
	}
	switch done {
	case len(steps):
		return resCompleted
	case 0:
		return resFailed
	}
	return resPartial
}

// actionTarget names what a finished action acted on: a VM (with its
// identity when known), a project, or the secrets. A VM is named only by a
// request about a VM; the VM a reply names (the copy a clone made, the VM a
// start started) wins over the request's. The projects are those that list
// the VM now and the one the action named, even when joining it failed.
func (m *dashModel) actionTarget(rec *message, r *dashResult) {
	req := r.act.Req
	answered := r.err == nil && r.resp != nil && r.resp.Error == ""
	switch {
	case secretOps[req.Op]:
		rec.target = "Secrets"
		return
	case vmOps[req.Op], req.Op == helperipc.OpControl && req.Name != "":
		name, label := req.Name, req.Label
		switch {
		case r.target != "":
			name = r.target
		case req.Op == helperipc.OpClone:
			name = req.NewName
		case req.Op == helperipc.OpHostname && answered && req.NewName != "":
			name = req.NewName
		}
		if answered && len(r.resp.VMs) == 1 && (name == "" || r.resp.VMs[0].Name == name) {
			v := r.resp.VMs[0]
			name, rec.def, rec.inst = v.Name, v.Definition, v.Instance
			if v.Label != "" {
				label = v.Label
			}
		}
		if v, ok := app.VMOfName(m.allVMs, name); ok && name != "" && (rec.def == "" || v.Definition == rec.def) {
			label = v.Label
			if rec.def == "" {
				rec.def, rec.inst = v.Definition, v.Instance
			}
		}
		if name == "" {
			return
		}
		rec.target, rec.vm = app.LabelAndHost(label, name), name
		rec.projects = m.projectsOfVM(name)
		if req.Op == opRouteApply {
			// A route has two ends: the record is in the projects of
			// either, and in those the route was checked again for.
			_, recheck := routeApplyLists(r.act.Argv)
			if e, ok := routeEditOf(r.act.Argv); ok {
				recheck = append(append(recheck, m.projectsOfVM(e.From)...), m.projectsOfVM(e.To)...)
			}
			for _, p := range recheck {
				if !slices.Contains(rec.projects, p) {
					rec.projects = append(rec.projects, p)
				}
			}
		}
	case strings.HasPrefix(req.Op, "dashboard-project") && strings.HasSuffix(req.Name, ".json"):
		rec.target, rec.projects = "Project "+term.Clean(m.projectName(req.Name)), []string{req.Name}
	case req.Op == helperipc.OpImageRemove, req.Op == opImageSign:
		name := req.Name
		if name == "" && len(r.act.Argv) > 0 {
			name = r.act.Argv[0]
		}
		if name != "" {
			rec.target = "Image " + term.Clean(name)
		}
	case req.Op == opImagePrune:
		rec.target = "Images"
	case req.Op == helperipc.OpVaultRemove, req.Op == helperipc.OpVaultUpgrade, req.Op == opVaultBackup, req.Op == opVaultRestore:
		name := req.Name
		if name == "" && len(r.act.Argv) > 0 {
			name = r.act.Argv[0]
		}
		if name != "" {
			rec.target = "Vault " + term.Clean(name)
		}
	case req.Op == opVaultKeygen:
		rec.target = "Vault recovery keys"
	case req.Op == opVaultVerify:
		if answered && len(r.resp.Vaults) == 1 && r.resp.Vaults[0].Name != "" {
			rec.target = "Vault " + term.Clean(r.resp.Vaults[0].Name)
		} else {
			rec.target = "Vault backup"
		}
	case req.Op == helperipc.OpDiskRemove:
		if req.Name != "" {
			rec.target = "Disk " + term.Clean(req.Name)
		}
	case req.Op == opGPUHandoff:
		addr := req.Name
		if addr == "" && len(r.act.Argv) >= 2 {
			addr = r.act.Argv[1]
		}
		if addr != "" {
			rec.target = "GPU " + term.Clean(addr)
		}
	case req.Op == opFirewallEdit:
		rec.target = "Host firewall"
	}
	if p := r.act.Project; p != "" && !slices.Contains(rec.projects, p) {
		rec.projects = append(rec.projects, p)
	}
}

// projectsOfVM are the projects that list vm as a VM member now.
func (m *dashModel) projectsOfVM(vm string) []string {
	var out []string
	for _, list := range [][]app.ProjectResult{m.homeIndex, m.opened} {
		for _, p := range list {
			if p.IsVMMember(vm) && !slices.Contains(out, p.Path) {
				out = append(out, p.Path)
			}
		}
	}
	return out
}

// projectName is the name of the project at path, as last read.
func (m *dashModel) projectName(path string) string {
	for _, list := range [][]app.ProjectResult{m.homeIndex, m.projects, m.opened} {
		for _, p := range list {
			if p.Path == path {
				return p.Name
			}
		}
	}
	return filepath.Base(filepath.Dir(path))
}

// record adds a record, newest last. The same record again straight after
// itself (a failing refresh, say) is kept once, with how many times.
func (m *dashModel) record(rec message) {
	now := m.clockNow()
	if n := len(m.msgs); n > 0 {
		last := &m.msgs[n-1]
		if last.kind == rec.kind && last.result == rec.result && last.target == rec.target && last.text == rec.text &&
			last.vm == rec.vm && last.def == rec.def && slices.Equal(last.projects, rec.projects) && last.hostWide == rec.hostWide &&
			len(rec.steps) == 0 && len(last.steps) == 0 {
			last.at, last.n = now, last.n+1
			return
		}
	}
	m.nextRec++
	rec.id, rec.first, rec.at, rec.n = m.nextRec, now, now, 1
	m.msgs = append(m.msgs, rec)
	if len(m.msgs) > maxMessages {
		m.msgs, m.msgEvicted = m.msgs[len(m.msgs)-maxMessages:], true
	}
}

// renameRecords follows a project renamed here: the records of the old path
// are the new one's.
func (m *dashModel) renameRecords(from, to string) {
	for i := range m.msgs {
		for j, p := range m.msgs[i].projects {
			if p == from {
				m.msgs[i].projects[j] = to
			}
		}
	}
}

// detachRecords lets go of a project deleted here: a project made later at
// the same path does not take over its records, which stay under All.
func (m *dashModel) detachRecords(path string) {
	for i := range m.msgs {
		m.msgs[i].projects = slices.DeleteFunc(slices.Clone(m.msgs[i].projects), func(p string) bool { return p == path })
	}
}

// vmSample is what a list read said of one VM: enough to tell a change of
// state from another VM saved under the same name.
type vmSample struct{ state, def string }

// observeVMs records the changes of state between the last list read and
// raw, the list as the daemon sent it (before any filter or sort). Only VMs
// in both, with the same definition, are compared: a VM saved again under
// the same name is another VM, not a change. A VM missing from a read is
// never taken as stopped or removed: a read of the running VMs leaves the
// stopped ones out.
func (m *dashModel) observeVMs(raw []helperipc.VMInfo, all bool) {
	next := map[string]vmSample{}
	for _, v := range raw {
		next[v.Name] = vmSample{v.State, v.Definition}
		prev, ok := m.sample[v.Name]
		if !ok || prev.state == "" || v.State == "" || prev.state == v.State || prev.def != v.Definition {
			continue
		}
		m.record(message{kind: recChange, result: resObserved, target: app.LabelAndHost(v.Label, v.Name), vm: v.Name,
			def: v.Definition, inst: v.Instance, text: app.Shown(prev.state) + " → " + app.Shown(v.State), projects: m.projectsOfVM(v.Name)})
	}
	if !all {
		for name, st := range m.sample {
			if _, ok := next[name]; !ok {
				next[name] = st // this read cannot speak for it
			}
		}
	}
	m.sample = next
}

// noteFindings records the Attention items a report added or cleared, after
// a report to compare with. An item is Cleared only when its check ran and
// passed; one the new report could not check stays (see deriveFindings), and
// one whose check no longer applies (the VM stopped, the image was removed)
// is recorded as no longer checked, with why.
func (m *dashModel) noteFindings(before, after []finding) {
	had := map[string]finding{}
	for _, f := range before {
		had[f.id()] = f
	}
	has := map[string]bool{}
	for _, f := range after {
		has[f.id()] = true
		if _, ok := had[f.id()]; !ok && f.unchecked == "" {
			m.record(m.findingRecord(f, resObserved, f.Problem))
		}
	}
	for _, f := range before {
		if has[f.id()] {
			continue
		}
		var rec message
		switch v, why := checkVerdict(m.rep, f); {
		case v == verdictPasses && f.Kind == "Inventory":
			rec = m.findingRecord(f, resCleared, "Reading resumed")
		case v == verdictPasses:
			rec = m.findingRecord(f, resCleared, "Passed the check")
		case v == verdictGone:
			rec = m.findingRecord(f, resObserved, "No longer checked: "+why)
		default:
			continue
		}
		rec.was = f.Problem
		m.record(rec)
	}
}

// findingRecord is the record of an Attention item, with the projects it
// belongs to now (or host-wide).
func (m *dashModel) findingRecord(f finding, result, text string) message {
	rec := message{kind: recChange, result: result, text: text, err: f.Level == "Error" && result == resObserved}
	switch f.Kind {
	case "Inventory":
		rec.target = "Inventory"
	case "Machine":
		if v, ok := app.VMOfName(m.rep.VMs, f.Key); ok {
			rec.target = app.LabelAndHost(v.Label, v.Name)
		} else {
			rec.target = f.Name
		}
		rec.vm = f.Key
	default:
		rec.target = f.Kind + " " + f.Name
	}
	switch f.Kind {
	case "Machine", "Vault", "Disk", "Image", "Policy", "Route":
		for _, list := range [][]app.ProjectResult{m.homeIndex, m.opened} {
			for _, p := range list {
				if itemInProject(p, f.AttnItem, m.rep) && !slices.Contains(rec.projects, p.Path) {
					rec.projects = append(rec.projects, p.Path)
				}
			}
		}
	case "Build":
		if f.Screen == screenMachines && f.Key != "" {
			for _, list := range [][]app.ProjectResult{m.homeIndex, m.opened} {
				for _, p := range list {
					if itemInProject(p, f.AttnItem, m.rep) && !slices.Contains(rec.projects, p.Path) {
						rec.projects = append(rec.projects, p.Path)
					}
				}
			}
		} else {
			rec.hostWide = true
		}
	default:
		rec.hostWide = true
	}
	return rec
}

// The views of Activity, chosen with f.
const (
	actAll = iota
	actProblems
	actActions
	actChanges
	actMessages
	numActViews
)

var actViewNames = [numActViews]string{"All", "Problems", "Actions", "Changes", "Messages"}

func actShows(view int, r message) bool {
	switch view {
	case actProblems:
		return r.err || r.result == resFailed || r.result == resPartial || r.result == resUnknown
	case actActions:
		return r.kind == recAction
	case actChanges:
		return r.kind == recChange
	case actMessages:
		return r.kind == recMessage
	}
	return true
}

// actInScope: the record belongs in the Home project selection. Messages
// that name no resource are shown for All only.
func (m *dashModel) actInScope(r message) bool {
	return m.scope.path == "" || r.hostWide || slices.Contains(r.projects, m.scope.path)
}

// actList is what Activity shows: the records of the selection and view.
func (m *dashModel) actList() []message {
	return keep(m.msgs, func(r message) bool { return m.actInScope(r) && actShows(m.actView, r) })
}

// actCount is the count in the section row.
func (m *dashModel) actCount() string {
	total := len(keep(m.msgs, m.actInScope))
	what := "This session"
	if m.msgEvicted {
		what = fmt.Sprintf("Last %d", maxMessages)
	}
	if m.actView != actAll {
		return fmt.Sprintf("%s · %s: %d of %d", what, actViewNames[m.actView], len(m.actList()), total)
	}
	return fmt.Sprintf("%s · %d %s", what, total, term.Plural(total, "entry", "entries"))
}

// openMessages shows Activity, from the screen it was opened on.
func (m *dashModel) openMessages() {
	if m.mode != modeMessages {
		m.msgBack = m.mode
	}
	m.actFollow, m.actDetail = true, 0
	m.mode = modeMessages
}

// actSelected is the selected record of the view. The selection stays on
// its record while new ones arrive, unless it follows the newest; when its
// record is let go or filtered out, it stays at the same place in the list.
func (m *dashModel) actSelected() (message, bool) {
	list := m.actList()
	if len(list) == 0 {
		return message{}, false
	}
	switch i := slices.IndexFunc(list, func(r message) bool { return r.id == m.actSelID }); {
	case m.actFollow:
		m.actSel = len(list) - 1
	case i >= 0:
		m.actSel = i
	}
	m.actSel = max(min(m.actSel, len(list)-1), 0)
	m.actSelID = list[m.actSel].id
	return list[m.actSel], true
}

// openRecord is the record open on its page.
func (m *dashModel) openRecord() (message, bool) {
	for _, r := range m.msgs {
		if r.id == m.actDetail {
			return r, true
		}
	}
	return message{}, false
}

func (m *dashModel) messagesKey(k dashKey) *app.DashAction {
	if m.actDetail != 0 {
		return m.recordKey(k)
	}
	n := len(m.actList())
	switch {
	case k.code == keyRune && (k.r == '?' || k.r == 'h'):
		m.openHelp(modeMessages)
	case k.code == keyTab || k.code == keyBackTab:
		return m.tab(k)
	case k.code == keyRune && isScreenKey(k.r):
		return m.gotoKey(k.r)
	case k.code == keyRune && k.r == 'p':
		return m.chooseScope()
	case k.code == keyRune && k.r == 'f':
		return m.chooseActView()
	case k.code == keyEnter:
		if r, ok := m.actSelected(); ok {
			m.actDetail, m.actTop = r.id, 0
		}
	case k.code == keyEsc || (k.code == keyRune && (k.r == 'q' || k.r == 'm')):
		m.mode = m.msgBack
	case k.code == keyUp || k.code == keyDown || k.code == keyPgUp || k.code == keyPgDn || k.code == keyHome ||
		k.code == keyRune && (k.r == 'k' || k.r == 'j'):
		m.actSelected() // the selection as shown
		code := k.code
		if k.code == keyRune {
			code = map[rune]int{'k': keyUp, 'j': keyDown}[k.r]
		}
		moveSel(&m.actSel, n, code)
		m.actFollow = m.actSel == n-1
		if l := m.actList(); m.actSel < len(l) {
			m.actSelID = l[m.actSel].id
		}
	case k.code == keyEnd:
		m.actFollow = true
	}
	return nil
}

// recordKey handles keys on a record's page.
func (m *dashModel) recordKey(k dashKey) *app.DashAction {
	r, ok := m.openRecord()
	switch {
	case !ok, k.code == keyEsc, k.code == keyRune && k.r == 'q':
		m.actDetail = 0
	case k.code == keyRune && (k.r == '?' || k.r == 'h'):
		m.openHelp(modeMessages)
	case k.code == keyRune && k.r == 'm':
		m.actDetail = 0
	case k.code == keyTab || k.code == keyBackTab:
		m.actDetail = 0
		return m.tab(k)
	case k.code == keyRune && isScreenKey(k.r):
		m.actDetail = 0
		return m.gotoKey(k.r)
	case k.code == keyUp || k.code == keyRune && k.r == 'k':
		m.actTop--
	case k.code == keyDown || k.code == keyRune && k.r == 'j':
		m.actTop++
	case k.code == keyPgUp:
		m.actTop -= m.recordPage()
	case k.code == keyPgDn:
		m.actTop += m.recordPage()
	case k.code == keyHome:
		m.actTop = 0
	case k.code == keyEnd:
		m.actTop = 1 << 20 // the drawing stops at the end
	case k.code == keyEnter && r.vm != "":
		// The VM is checked again now: one saved since under the same
		// name is another VM, and is never selected in its place.
		if !m.recordOpens(r) {
			m.say(m.recordGone(r), false)
			return nil
		}
		m.actDetail = 0
		return m.jump(app.AttnItem{Kind: "Machine", Name: term.Clean(r.vm), Key: r.vm, Screen: screenMachines, Section: "All"})
	}
	m.actTop = max(m.actTop, 0)
	return nil
}

// recordPage is how far Page Up and Page Down move the open record: the
// lines the last drawing showed, less one, or before any drawing, what the
// window holds.
func (m *dashModel) recordPage() int {
	if m.actPage > 0 {
		return max(m.actPage-2, 1)
	}
	return max(m.h-8, 1)
}

// recordOpens: the record's VM is listed now and is the same VM: the same
// definition. A record that does not know the definition opens nothing,
// since a VM of the same name may be another one.
func (m *dashModel) recordOpens(r message) bool {
	if r.vm == "" || r.def == "" {
		return false
	}
	v, ok := app.VMOfName(m.allVMs, r.vm)
	return ok && v.Definition == r.def
}

// recordGone says why a record's VM is not opened.
func (m *dashModel) recordGone(r message) string {
	_, listed := app.VMOfName(m.allVMs, r.vm)
	switch {
	case r.def == "":
		return "This entry does not identify its VM. A VM of the same name is not opened in its place"
	case listed:
		return "The VM of the same name listed now was saved since. It is another VM and is not opened in its place"
	}
	return "The VM of this entry is not listed now"
}

// chooseActView picks what Activity shows.
func (m *dashModel) chooseActView() *app.DashAction {
	notes := [numActViews]string{"Every Entry", "Failed, Partial and Unknown Outcomes, and Errors", "What This Dashboard Did", "What Reads Showed Changing", "Other Messages of the Bottom Line"}
	var items []menuItem
	for v := range numActViews {
		n := len(keep(m.msgs, func(r message) bool { return m.actInScope(r) && actShows(v, r) }))
		items = append(items, menuItem{label: actViewNames[v], note: fmt.Sprintf("%d. %s", n, notes[v])})
	}
	m.askMenu("Show Activity", items, m.actView, m.mode, func(i int) *app.DashAction {
		m.actView, m.actFollow = i, true
		return nil
	})
	return nil
}

// messagesScreen draws Activity, newest at the bottom, in body rows.
func (m *dashModel) messagesScreen(w, body int) []string {
	if m.actDetail != 0 {
		return m.recordScreen(w, body)
	}
	say := func(s, style string) []string { return []string{m.fit([]seg{{" " + s, style}}, w, false, "")} }
	list := m.actList()
	switch {
	case len(m.msgs) == 0:
		return say("Nothing yet", term.AnsiDim)
	case len(list) == 0 && m.actView != actAll:
		return say("No matching entries. Press f to show all", term.AnsiDim)
	case len(list) == 0:
		return say("Nothing recorded for this project yet", term.AnsiDim)
	}
	sel, _ := m.actSelected()
	var cells [][]tcell
	for _, r := range list {
		text := r.text
		if r.n > 1 {
			text += fmt.Sprintf(" ×%d", r.n)
		}
		cells = append(cells, []tcell{{m.set.clock(r.at), term.AnsiDim}, {r.result, resultStyle(r)}, {app.Dash(r.target), term.AnsiBold}, {text, ""}})
	}
	return m.withLines(w, body, recordLines(sel), func(room int) []string {
		return m.table([]tcol{{head: "TIME"}, {head: "RESULT"}, {head: "TARGET", drop: 1, mid: true}, {head: "SUMMARY", last: true}}, cells, m.actSel, w, room)
	})
}

func resultStyle(r message) string {
	switch r.result {
	case resCompleted, resCleared:
		return term.AnsiGreen
	case resPartial, resUnknown:
		return term.AnsiYellow
	case resFailed, resError:
		return term.AnsiRed
	case resObserved:
		if r.err {
			return term.AnsiRed
		}
		return term.AnsiCyan
	}
	return term.AnsiDim
}

// recordLines are the lines under the list about the selected record: its
// whole text, its steps, how often.
func recordLines(r message) []string {
	out := []string{r.text}
	if len(r.steps) > 0 {
		var parts []string
		for _, s := range r.steps {
			parts = append(parts, s.name+": "+s.result)
		}
		out = append(out, strings.Join(parts, " · "))
	}
	return out
}

// recordScreen draws one record's page: a line that names it and its
// result, which stays, over the rest, which scrolls.
func (m *dashModel) recordScreen(w, body int) []string {
	r, ok := m.openRecord()
	if !ok {
		return []string{m.fit(plain(" This entry is no longer kept"), w, false, "")}
	}
	top := m.fit([]seg{{" Activity Entry · ", term.AnsiDim}, {r.result, resultStyle(r)}}, w, false, "")
	out := []string{""}
	when := m.set.clock(r.at)
	if r.n > 1 {
		when += fmt.Sprintf(" · %d times since %s", r.n, m.set.clock(r.first))
	}
	rows := [][2]string{{"Result", r.result}, {"Target", app.Dash(r.target)}, {"Time", when}}
	if len(r.projects) > 0 {
		var names []string
		for _, p := range r.projects {
			names = append(names, m.projectName(p))
		}
		rows = append(rows, [2]string{"Projects", term.Clean(strings.Join(names, ", "))})
	}
	rows = append(rows, [2]string{"Summary", r.text})
	if r.was != "" {
		rows = append(rows, [2]string{"Before", r.was})
	}
	if r.kind == recChange && r.result != resFailed {
		rows = append(rows, [2]string{"Source", "Seen between two reads of this dashboard. Not attributed to anyone"})
	}
	if r.vm != "" && !m.recordOpens(r) {
		rows = append(rows, [2]string{"Opens", m.recordGone(r)})
	}
	rows = append(rows, r.details...)
	for _, row := range rows {
		for i, l := range wrapText(term.Clean(row[1]), max(w-13, 20)) {
			label := ""
			if i == 0 {
				label = row[0]
			}
			out = append(out, m.fit([]seg{{fmt.Sprintf(" %-10s ", label), term.AnsiDim}, {l, resultIf(row[0] == "Result" && i == 0, r)}}, w, false, ""))
		}
	}
	if len(r.steps) > 0 {
		// Each step on its own line; why one failed wraps under it.
		out = append(out, "", m.fit([]seg{{" Steps", term.AnsiDim}}, w, false, ""))
		nameW := 0
		for _, st := range r.steps {
			nameW = max(nameW, len(st.name))
		}
		for _, st := range r.steps {
			why := wrapText(term.Clean(st.why), max(w-nameW-17, 20))
			if len(why) == 0 {
				why = []string{""}
			}
			for i, l := range why {
				name, res := "", ""
				if i == 0 {
					name, res = st.name, st.result
				}
				out = append(out, m.fit([]seg{{fmt.Sprintf("   %-*s  ", nameW, name), term.AnsiBold},
					{fmt.Sprintf("%-10s ", res), resultStyle(message{result: res})}, {l, ""}}, w, false, ""))
			}
		}
	}
	m.actPage = body - 1
	return append([]string{top}, m.pageWindow(out, body-1, w, &m.actTop)...)
}

func resultIf(on bool, r message) string {
	if on {
		return resultStyle(r)
	}
	return ""
}
