package dashboard

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// Apply to VM: a policy file applies to any VM this account may manage. The
// user chooses the file and the VM (from a file on Access › Policy Files, or
// from a VM on Machines), the daemon previews the change on that VM, and the
// review shows the file, the VM, when the change takes effect and every
// change before anything is sent. The VM gets a private copy of the file
// with its own hostname (app.PolicyForVM); the file stays as it is, and
// nothing records that the VM came from it.
//
// The preview, the review and the apply are one prepared candidate: the same
// bytes, the same VM and the base the preview saw. A changed file, a VM that
// was replaced or restarted, or a late answer to an earlier choice asks for a
// new preview instead of applying anything else.

// polTarget is a VM that a policy can be applied to, as it was when chosen.
type polTarget struct {
	name, label string
	state       string // as Machines shows it
	def, inst   string // definition and instance, when the VM list has them
	running     bool   // the daemon's word: the rules are live
	base        string // the policy list's base, bound to the preview
	text        string // its policy in force (running) or saved (stopped)
}

func (t polTarget) shown() string { return app.LabelAndHost(t.label, t.name) }

// stateShown is the VM's state as Machines shows it: "Running".
func (t polTarget) stateShown() string { return app.Shown(t.state) }

// polPrep is one policy file prepared for one VM.
type polPrep struct {
	seq     int
	file    app.PolFile
	sum     [32]byte // of the file's bytes as read and checked
	text    []byte   // what is previewed and sent
	pol     *policy.Policy
	vm      polTarget
	back    dashMode // where the flow started: Policies, a policy, Machines
	fromVM  bool     // the VM was chosen first (Machines)
	compare bool     // read-only: a comparison, nothing is sent
	sel     int      // the choice to return to on Back
	apply   *helperipc.ApplyResult
}

// polTargets are the VMs this account may manage, from the policy list
// (the daemon's own choice), with labels and identities from the VM list.
// The VM list never adds a VM.
func (m *dashModel) polTargets() []polTarget {
	var out []polTarget
	for _, v := range m.polLive {
		t := polTarget{name: v.Name, running: v.Running, base: v.Base, text: v.Text, state: helperipc.StateStopped}
		if v.Running {
			t.state = helperipc.StateRunning
		}
		if vi, ok := app.VMOfName(m.allVMs, v.Name); ok {
			t.label, t.def, t.inst, t.state = vi.Label, vi.Definition, vi.Instance, app.State(vi)
		}
		out = append(out, t)
	}
	return out
}

func (m *dashModel) polTarget(name string) (polTarget, bool) {
	for _, t := range m.polTargets() {
		if t.name == name {
			return t, true
		}
	}
	return polTarget{}, false
}

// sameVM: cur is still the VM that was chosen as t. A running VM must still
// run as the same instance; any VM must keep its definition.
func sameVM(t, cur polTarget) bool {
	return cur.def == t.def && cur.running == t.running && (!t.running || cur.inst == t.inst)
}

// fileTag names a policy file in a choice or a review: its file name, with
// its directory when another listed file has the same name.
func (m *dashModel) fileTag(f app.PolFile) string {
	for _, o := range m.polFiles {
		if o.Path != f.Path && o.File == f.File {
			return f.File + " (" + app.HomeShort(f.Dir) + ")"
		}
	}
	return f.File
}

// applyFromFile is the a key on a policy file: choose the VM.
func (m *dashModel) applyFromFile(f app.PolFile, back dashMode, sel int) *app.DashAction {
	switch {
	case f.Unread != "":
		m.say("This file cannot be read: "+term.Clean(f.Unread), true)
		return nil
	case f.Pol == nil:
		m.say("Fix the problems in this file first", true)
		return nil
	case m.polVMErr != "":
		m.say("Cannot choose a VM. "+m.polVMErr, true)
		return nil
	}
	targets := m.polTargets()
	tag := term.Clean(m.fileTag(f))
	if len(targets) == 0 {
		if m.readOnly {
			m.say("There is no VM to compare "+tag+" with", true)
			return nil
		}
		m.askMenu("No VM that this account can manage. Create one from "+tag+"?", []menuItem{
			{label: "Back", note: "Leave the File As It Is"},
			{label: "New VM", note: "Open New VM With This File as Its Template"},
		}, 0, back, func(i int) *app.DashAction {
			if i == 1 {
				return m.newVMFromPolicy(f, back)
			}
			return nil
		})
		return nil
	}
	var items []menuItem
	for i, t := range targets {
		note := t.stateShown()
		if t.name == f.Pol.Name {
			note += " · Hostname in File"
			if sel < 0 {
				sel = i
			}
		}
		items = append(items, menuItem{label: t.shown(), note: note})
	}
	title := "Apply " + tag + " to which VM? The file stays as it is"
	if m.readOnly {
		title = "Compare " + tag + " with which VM? Comparison only"
	}
	m.askMenu(title, items, max(sel, 0), back, func(i int) *app.DashAction {
		t := targets[i]
		cur, ok := m.polTarget(t.name)
		if !ok || !sameVM(t, cur) {
			m.say(term.Clean(t.shown())+" changed while the list was open. Choose again", true)
			return m.applyFromFile(f, back, i)
		}
		return m.preparePolicy(f, cur, back, false, i)
	})
	return nil
}

// polChoose is a VM waiting for the policy files to be read, and the
// screen it was chosen on. The definition and instance tell a VM replaced
// under the same name while the files were read.
type polChoose struct {
	name, def, inst string
	back            dashMode
}

// same reports whether v is still the VM that was chosen.
func (c polChoose) same(v helperipc.VMInfo) bool {
	return v.Name == c.name && v.Definition == c.def && v.Instance == c.inst
}

// applyFromVM is P on Machines: read the policy files and the VMs' policies
// again, then choose a file for the selected VM.
func (m *dashModel) applyFromVM(v helperipc.VMInfo, back dashMode) *app.DashAction {
	m.polChooseFor = &polChoose{name: v.Name, def: v.Definition, inst: v.Instance, back: back}
	m.say("Reading the policy files...", false)
	return &app.DashAction{Req: helperipc.Request{Op: opPolicyScan}, Local: true}
}

// chooseFileFor lists the valid policy files for the VM v.
func (m *dashModel) chooseFileFor(v helperipc.VMInfo, sel int, back dashMode) {
	if m.polVMErr != "" {
		m.say("Cannot apply a policy. "+m.polVMErr, true)
		return
	}
	t, ok := m.polTarget(v.Name)
	if !ok {
		m.say("This account cannot change the policy of "+term.Clean(app.LabelAndHost(v.Label, v.Name)), true)
		return
	}
	var files []app.PolFile
	var items []menuItem
	for _, f := range m.polFiles {
		if f.Pol == nil {
			continue
		}
		note := "Hostname in File: " + f.Pol.Name
		if f.Pol.Name == v.Name {
			note += " (This VM)"
		}
		files = append(files, f)
		items = append(items, menuItem{label: m.fileTag(f), note: note})
	}
	if len(files) == 0 {
		m.say("No valid policy file to apply. Access › Policy Files can make one", true)
		return
	}
	title := "Apply which policy file to " + term.Clean(t.shown()) + "? The file stays as it is"
	if m.readOnly {
		title = "Compare which policy file with " + term.Clean(t.shown()) + "? Comparison only"
	}
	m.askMenu(title, items, min(max(sel, 0), len(items)-1), back, func(i int) *app.DashAction {
		cur, ok := m.polTarget(t.name)
		if !ok || !sameVM(t, cur) {
			m.say(term.Clean(t.shown())+" changed while the list was open. Nothing was done", true)
			return nil
		}
		return m.preparePolicy(files[i], cur, back, true, i)
	})
}

// preparePolicy makes the copy of file f for the VM t and asks the daemon
// for a preview. A read-only dashboard compares the two policies here and
// sends nothing.
func (m *dashModel) preparePolicy(f app.PolFile, t polTarget, back dashMode, fromVM bool, sel int) *app.DashAction {
	text, pol, err := app.PolicyForVM(f.Text, t.name)
	if err != nil {
		m.say(term.UpperFirst(term.Clean(term.ErrText(err))), true)
		m.mode = back
		return nil
	}
	m.polSeq++
	p := &polPrep{seq: m.polSeq, file: f, sum: sha256.Sum256(f.Text), text: text, pol: pol, vm: t,
		back: back, fromVM: fromVM, compare: m.readOnly, sel: sel}
	m.polPrep = p
	if p.compare {
		m.policyCompare(p)
		return nil
	}
	return m.start(&app.DashAction{Req: helperipc.Request{Op: helperipc.OpApply, Name: t.name, Policy: string(text), DryRun: true, ApplyBase: t.base},
		Argv: []string{t.shown(), strconv.Itoa(p.seq)}, Busy: "checking the changes for " + term.Clean(t.shown())})
}

// reviewBack returns from a review to the choice it came from, with the
// same file or VM selected.
func (m *dashModel) reviewBack(p *polPrep) *app.DashAction {
	if p.fromVM {
		v, ok := app.VMOfName(m.allVMs, p.vm.name)
		if !ok || v.Definition != p.vm.def {
			m.mode = p.back
			m.say(term.Clean(p.vm.shown())+" was replaced or removed. Choose the VM again", true)
			return nil
		}
		m.chooseFileFor(v, p.sel, p.back)
		return nil
	}
	return m.applyFromFile(p.file, p.back, p.sel)
}

// reviewHead is the first lines of a review: the file, the VM, the hostname
// in the copy and when the change applies.
func (m *dashModel) reviewHead(p *polPrep) []string {
	row := func(k, v string) string { return k + ": " + v }
	out := []string{row("File", app.HomeShort(p.file.Path)), row("VM", p.vm.shown()+" · "+p.vm.stateShown())}
	if p.file.Pol.Name != p.vm.name {
		out = append(out, row("Hostname", p.file.Pol.Name+" in the file, "+p.vm.name+" in the copy applied"))
	}
	var names []string
	for _, path := range m.projectsOfVM(p.vm.name) {
		names = append(names, m.projectName(path))
	}
	if len(names) > 0 {
		out = append(out, row("Projects", strings.Join(names, ", ")+". Checked again after a change"))
	}
	return out
}

// policyCompare shows a read-only comparison of the copy with the VM's
// policy as the policy list read it.
func (m *dashModel) policyCompare(p *polPrep) {
	info := m.reviewHead(p)
	live, err := policy.Parse([]byte(p.vm.text))
	switch {
	case err != nil:
		info = append(info, "", "The policy of this VM cannot be read.")
	default:
		d := diffPolicies(live, p.pol)
		if len(d) == 0 {
			info = append(info, "", "Same settings as the VM's policy.")
		} else {
			info = append(info, "", "Differences from the VM's policy:")
			for _, x := range d {
				info = append(info, "  "+x.Sign+" "+x.Text)
			}
		}
	}
	info = append(info, "", "Comparison only. Read-only mode changes nothing.")
	m.askMenuInfo("Compare Policy", info, []menuItem{{label: "Back", note: "Choose Another VM or File"}}, 0, p.back, func(int) *app.DashAction {
		return m.reviewBack(p)
	})
	m.menu.esc = func() *app.DashAction { return m.reviewBack(p) }
}

// policyPreviewed takes the daemon's preview: it opens the review of the
// candidate it was asked for, or is dropped when another choice came since.
func (m *dashModel) policyPreviewed(r dashResult) *app.DashAction {
	m.finishing = nil // a preview is no action of its own in Activity
	m.busy, m.status, m.statusE = "", "", false
	p := m.polPrep
	if p == nil || len(r.act.Argv) != 2 || r.act.Argv[1] != strconv.Itoa(p.seq) {
		return nil
	}
	switch {
	case r.err != nil:
		m.say("Cannot check the changes for "+term.Clean(p.vm.shown())+": "+term.Clean(term.ErrText(r.err)), true)
		m.mode = p.back
		return nil
	case r.resp.Apply != nil && r.resp.Apply.RequiresStop:
		m.policyBlocked(p, r.resp.Error)
		return nil
	case r.resp.Error != "":
		m.say(term.UpperFirst(term.Clean(r.resp.Error))+". VM: "+term.Clean(p.vm.shown()), true)
		m.mode = p.back
		return nil
	case r.resp.Apply == nil || r.resp.Apply.Base == "":
		m.say("The daemon did not return a preview of the change. Nothing was changed", true)
		m.mode = p.back
		return nil
	}
	p.apply = r.resp.Apply
	m.policyReview(p)
	return nil
}

// policyBlocked is the review of a change that a running VM cannot take:
// the setting that needs a stop, and where to go from here.
func (m *dashModel) policyBlocked(p *polPrep, why string) {
	info := append(m.reviewHead(p), "",
		"Stop required: "+term.UpperFirst(term.Clean(why)),
		"Stop the VM on Machines, then choose Apply to VM again: the change is then saved for its next start. A stop and start alone does not apply the file.")
	m.askMenuInfo("Review Policy Change", info, []menuItem{
		{label: "Back", note: "Choose Another VM or File"},
		{label: "Open in Machines", note: "Select " + p.vm.shown()},
	}, 0, p.back, func(i int) *app.DashAction {
		if i == 1 {
			return m.showInMachines(p.vm.name, p.back)
		}
		return m.reviewBack(p)
	})
	m.menu.esc = func() *app.DashAction { return m.reviewBack(p) }
}

// showInMachines opens Machines with the VM name selected, as a jump that
// Esc returns from.
func (m *dashModel) showInMachines(name string, from dashMode) *app.DashAction {
	m.mode = from
	m.pushBack()
	m.filter, m.listSec = "", listAll
	act := m.gotoSection(screenMachines, machinesSection(listAll))
	m.setVMs(m.allVMs)
	if i := slices.IndexFunc(m.vms, func(v helperipc.VMInfo) bool { return v.Name == name }); i >= 0 {
		m.sel = i
	}
	return act
}

// policyReview shows what the daemon's preview says the candidate changes,
// with Back first and selected.
func (m *dashModel) policyReview(p *polPrep) {
	a := p.apply
	var info []infoLine
	addMeta := func(s string) { info = append(info, infoLine{s, infoMeta}) }
	addHead := func(s string) { info = append(info, infoLine{s, infoHeading}) }
	addPlain := func(s string) { info = append(info, infoLine{s, infoPlain}) }
	addWarn := func(s string) { info = append(info, infoLine{s, infoWarn}) }
	for _, h := range m.reviewHead(p) {
		addMeta(h)
	}
	when := "At the next start. The VM stays stopped"
	switch {
	case a.Live && len(a.Changes) == 0 && a.SavedDiffers:
		when = "At the next start. The running VM already uses these rules"
	case a.Live:
		when = "Now, and at the next start"
	}
	addMeta("Applies: " + when)
	// The earlier Partial is named only while this preview still shows it:
	// the same VM, run as the same instance, the same rules, and a saved
	// policy that still differs. A preview that shows it saved clears it.
	if pending, ok := m.polPending[p.vm.name]; ok {
		same := pending.def == p.vm.def && pending.inst == p.vm.inst && bytes.Equal(pending.text, p.text)
		switch {
		case same && a.Live && a.SavedDiffers:
			addWarn("Earlier result: Partial. The rules are active now and were not saved for the next start.")
		case same, pending.def != p.vm.def, pending.inst != p.vm.inst:
			delete(m.polPending, p.vm.name)
		}
	}
	addPlain("")
	action := "Apply Now"
	if !a.Live {
		action = "Save for Next Start"
	}
	items := []menuItem{{label: "Back", note: "Change Nothing"}}
	switch {
	case len(a.Changes) == 0 && a.Live && a.SavedDiffers:
		addWarn("Its saved policy for the next start differs, so a restart would restore other rules.")
		info = append(info, savedChangeStyled(a)...)
		items = append(items, menuItem{label: "Save for Next Start", note: "Save These Rules Without a Change to the Active Ones"})
	case len(a.Changes) == 0 && a.Live:
		addPlain("Already matches this VM: the running VM uses these rules, and they are saved for its next start.")
	case len(a.Changes) == 0:
		addPlain("Already matches this VM: the saved policy is the same.")
	case len(a.Changes) == 1 && a.Changes[0] == "~ policy text, with the same settings":
		addPlain("Only the text differs from the saved policy: its layout, or the image it names for new VMs. The VM's settings are the same.")
		items = append(items, menuItem{label: action, note: "Save This Text as the VM's Policy"})
	default:
		addHead("Changes:")
		for _, c := range a.Changes {
			addPlain("  " + c)
		}
		if live, err := policy.Parse([]byte(p.vm.text)); err == nil {
			for _, x := range diffPolicies(live, p.pol) {
				if x.Loose {
					addWarn("Disables protection: " + x.Text)
				}
			}
		}
		if a.Live {
			addWarn("Connections that the new rules no longer allow are closed.")
			if !slices.Equal(a.SavedChanges, a.Changes) {
				info = append(info, savedChangeStyled(a)...)
			}
			if !a.OnlyRemoves {
				addWarn("May add access: read every change before applying.")
			}
		} else {
			addPlain("Replaces the complete saved policy. The VM stays stopped, and keeps its image. A saved policy does not guarantee that the VM starts.")
		}
		items = append(items, menuItem{label: action, note: "Exactly the Changes Shown"})
	}
	if rows := m.reviewRoutes(p); len(rows) > 0 {
		addPlain("")
		addHead("Routes of " + p.vm.name + ", checked against the policies of the VMs at their other ends:")
		for _, r := range rows {
			addPlain(r)
		}
		addMeta("Applying changes this VM only. The VMs at the other ends keep their policies.")
	}
	m.askMenuStyled("Review Policy Change", info, items, 0, p.back, func(i int) *app.DashAction {
		if i == 0 {
			return m.reviewBack(p)
		}
		return m.policyCommit(p)
	})
	m.menu.esc = func() *app.DashAction { return m.reviewBack(p) }
}

// offerEditedPolicyReview prompts to review a changed, valid policy file when
// exactly one manageable VM matches its hostname.
func (m *dashModel) offerEditedPolicyReview(path string) {
	if m.readOnly || (m.mode != modePolicies && m.mode != modePolicy) {
		return
	}
	idx := slices.IndexFunc(m.polFiles, func(f app.PolFile) bool { return f.Path == path })
	if idx < 0 || m.polFiles[idx].Pol == nil {
		return
	}
	f := m.polFiles[idx]
	var matches []polTarget
	for _, t := range m.polTargets() {
		if t.name == f.Pol.Name {
			matches = append(matches, t)
		}
	}
	if len(matches) != 1 {
		return
	}
	target := matches[0]
	back := m.mode
	info := []infoLine{
		{"File: " + app.HomeShort(f.Path), infoMeta},
		{"Matching VM: " + target.shown(), infoMeta},
		{"", infoPlain},
		{"The policy file changed. Changing a file does not update any VM until you review and apply it.", infoPlain},
	}
	items := []menuItem{
		{label: "Done", note: "Keep the File Only"},
		{label: "Review for this VM", note: "Preview Changes for " + target.shown()},
	}
	m.askMenuStyled("Policy File Changed", info, items, 0, back, func(i int) *app.DashAction {
		if i == 1 {
			return m.preparePolicy(f, target, back, false, 0)
		}
		return nil
	})
}

// reviewRoutes checks the routes of the copy against the policies of the
// other VMs this account may manage: a VM at the other end that is not
// among them is Unchecked.
func (m *dashModel) reviewRoutes(p *polPrep) []string {
	ends := []app.PolicyEnd{{VM: p.vm.name, File: p.file.File, Pol: p.pol}}
	names := map[string]bool{}
	for _, r := range p.pol.Network.Routes {
		names[r.To] = true
	}
	for _, l := range p.pol.Network.Listen {
		for _, f := range l.From {
			if f != policy.PeerHost && !strings.Contains(f, "/") {
				names[f] = true
			}
		}
	}
	for _, t := range m.polTargets() {
		if t.name == p.vm.name {
			continue
		}
		q, err := policy.Parse([]byte(t.text))
		if err != nil {
			continue
		}
		for _, r := range q.Network.Routes {
			if r.To == p.vm.name {
				names[t.name] = true
			}
		}
		if names[t.name] {
			ends = append(ends, app.PolicyEnd{VM: t.name, File: t.name, Pol: q})
		}
	}
	if len(names) == 0 {
		return nil
	}
	var out []string
	for _, r := range app.CheckRoutes(ends) {
		if r.From != p.vm.name && r.To != p.vm.name {
			continue
		}
		status, note := r.Status, r.Note
		if status == app.CheckUnknown {
			other := r.To
			if other == p.vm.name {
				other = r.From
			}
			status, note = "Unchecked", "No VM named "+other+" that this account can manage"
		}
		line := fmt.Sprintf("  %s → %s, port %d: %s", r.From, r.To, r.Port, status)
		if note != "" {
			line += ". " + note
		}
		out = append(out, line)
	}
	return out
}

// policyCommit sends exactly the reviewed candidate, bound to the preview,
// after checking that the file and the VM are still the ones reviewed.
func (m *dashModel) policyCommit(p *polPrep) *app.DashAction {
	m.mode = p.back
	if m.polPrep != p || p.apply == nil {
		m.say("This review is out of date. Nothing was applied", true)
		return nil
	}
	if now, err := os.ReadFile(p.file.Path); err != nil || sha256.Sum256(now) != p.sum {
		m.say("The file "+term.Clean(p.file.File)+" changed after the review. Nothing was applied. Review it again", true)
		return nil
	}
	if cur, ok := m.polTarget(p.vm.name); !ok || !sameVM(p.vm, cur) {
		m.say(term.Clean(p.vm.shown())+" was stopped, started or replaced after the review. Nothing was applied. Review it again", true)
		return nil
	}
	tag := term.Clean(m.fileTag(p.file))
	// Only the save of rules already live: said so in the result.
	what := "apply"
	if len(p.apply.Changes) == 0 && p.apply.SavedDiffers {
		what = "save"
	}
	return m.start(&app.DashAction{Req: helperipc.Request{Op: helperipc.OpApply, Name: p.vm.name, Policy: string(p.text), ApplyBase: p.apply.Base},
		Argv: []string{p.vm.shown(), strconv.Itoa(p.seq), tag, what}, Busy: "applying " + tag + " to " + term.Clean(p.vm.shown())})
}

// polPending is a live change whose save for the next start failed: the
// rules the VM runs with now, kept to say so in the next review.
type polPending struct {
	def, inst string
	text      []byte
}

// policyApplied takes the answer to an apply that was sent: the Activity
// record (Partial when the rules are live and were not saved), what is
// pending, and fresh policy data.
func (m *dashModel) policyApplied(r dashResult) (text string, warn bool) {
	name, vm := term.Clean(r.act.Argv[0]), r.act.Req.Name
	tag, saving := "", false
	if len(r.act.Argv) > 3 {
		tag, saving = term.Clean(r.act.Argv[2]), r.act.Argv[3] == "save"
	}
	a := r.resp.Apply
	if m.polPending == nil {
		m.polPending = map[string]polPending{}
	}
	def, inst := "", ""
	if v, ok := app.VMOfName(m.allVMs, vm); ok {
		def, inst = v.Definition, v.Instance
	}
	switch {
	case a != nil && a.SaveFailed:
		m.polPending[vm] = polPending{def: def, inst: inst, text: bytes.Clone([]byte(r.act.Req.Policy))}
	case a != nil:
		delete(m.polPending, vm)
	}
	return applyOutcome(name, tag, saving, r.resp)
}

// applyOutcome words the answer to a policy apply for the status line and
// Activity, and says whether part of it needs a look (Partial). saving: the
// review offered only to save rules that were live already.
func applyOutcome(name, tag string, saving bool, r *helperipc.Response) (string, bool) {
	a := r.Apply
	what := "the policy"
	if tag != "" {
		what = tag
	}
	if a == nil {
		return "Applied " + what + " to " + name, false
	}
	n := len(a.Changes)
	switch {
	case a.SaveFailed && n == 0:
		return "Partial: " + name + " runs with these rules, and they were not saved for the next start. A restart would restore the previous rules. Choose Apply to VM again to retry the save", true
	case a.SaveFailed:
		return fmt.Sprintf("Partial: applied %s to %s (%d %s), and the rules were not saved for the next start. A restart would restore the previous rules. Choose Apply to VM again to retry the save",
			what, name, n, term.Plural(n, "change", "changes")), true
	case n == 0 && a.Live && saving:
		return "Saved the active rules for the next start of " + name, false
	case n == 0:
		return "No changes for " + name, false
	case !a.Live:
		return fmt.Sprintf("Saved %s for the next start of %s: %d %s", what, name, n, term.Plural(n, "change", "changes")), false
	}
	s := fmt.Sprintf("Applied %s to %s: %d %s", what, name, n, term.Plural(n, "change", "changes"))
	if a.Closed > 0 {
		s += fmt.Sprintf(", %d %s closed", a.Closed, term.Plural(a.Closed, "connection", "connections"))
	}
	return s, false
}

// safePolicyFile is the file name typed for a new policy file or a copy,
// with ".json" added when it has none, or why it cannot be used.
func safePolicyFile(name string) (string, string) {
	if name == "" {
		return "", "A file needs a name"
	}
	if !strings.HasSuffix(name, ".json") {
		name += ".json"
	}
	stem := strings.TrimSuffix(name, ".json")
	ok := stem != "" && len(name) <= 100 && !strings.HasPrefix(stem, ".") && !strings.HasPrefix(stem, "-")
	for _, r := range stem {
		ok = ok && (r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.')
	}
	if !ok || filepath.Base(name) != name {
		return "", "A file name has letters, digits, '-', '_' and '.', and ends in .json"
	}
	return name, ""
}

// fileTaken says whether a listed file has the name file in the directory dir.
func (m *dashModel) fileTaken(file, dir string) bool {
	return slices.ContainsFunc(m.polFiles, func(f app.PolFile) bool { return f.File == file && (dir == "" || f.Dir == dir) })
}

// savedChangeLines are the changes an apply to a running VM makes to the
// policy saved for its next start, as the daemon reported them.
func savedChangeStyled(a *helperipc.ApplyResult) []infoLine {
	if len(a.SavedChanges) == 0 {
		return nil
	}
	out := []infoLine{{"Changes at the next start:", infoHeading}}
	for _, c := range a.SavedChanges {
		out = append(out, infoLine{"  " + term.Clean(c), infoPlain})
	}
	if !a.SavedOnlyRemoves {
		out = append(out, infoLine{"May add access at the next start: read every change before saving.", infoWarn})
	}
	return out
}

func savedChangeLines(a *helperipc.ApplyResult) []string {
	if len(a.SavedChanges) == 0 {
		return nil
	}
	out := []string{"Changes at the next start:"}
	for _, c := range a.SavedChanges {
		out = append(out, "  "+term.Clean(c))
	}
	if !a.SavedOnlyRemoves {
		out = append(out, "Saving may add access at the next start. Read every change before saving.")
	}
	return out
}
