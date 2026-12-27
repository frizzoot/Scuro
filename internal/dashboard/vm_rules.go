package dashboard

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// Access › VM Rules is what each VM can do now: one row per VM whose policy
// this account can read, and under the list what the selected VM's policy
// gives it, counted. The policy files are templates (Policy Files); these
// are the rules each VM has. P applies a file, s saves the VM's rules as a
// file, Enter opens the VM's Reach details, o its routes.

// vmRules is one VM's rules, counted for the VM Rules section.
type vmRules struct {
	name, label, state string
	// policy says which rules these are: in effect now (running), saved for
	// the next start (stopped), with a save that did not complete, or
	// unavailable when the policy cannot be read.
	policy                   string
	pol                      *policy.Policy
	text                     string
	out, outGone, in, inGone int
	hostAccess               int
	refusals                 int // -1: not read
}

// Policy states of a VM's rules.
const (
	rulesInEffect   = "In Effect Now"
	rulesNextStart  = "Saved for Next Start"
	rulesPending    = "Save Pending"
	rulesUnreadable = "Unavailable"
)

// ruleVMs are the VMs of VM Rules, in the order the daemon lists their
// policies.
func (m *dashModel) ruleVMs() []vmRules {
	routes := m.allRoutes()
	var out []vmRules
	for _, p := range m.polLive {
		r := vmRules{name: p.Name, state: helperipc.StateStopped, text: p.Text, refusals: -1, policy: rulesNextStart}
		if p.Running {
			r.state, r.policy = helperipc.StateRunning, rulesInEffect
		}
		if v, ok := app.VMOfName(m.allVMs, p.Name); ok {
			r.label, r.state = v.Label, app.State(v)
			if pend, ok := m.polPending[p.Name]; ok && p.Running && pend.def == v.Definition && pend.inst == v.Instance {
				r.policy = rulesPending
			}
		}
		if pol, err := policy.Parse([]byte(p.Text)); err == nil {
			r.pol = pol
		} else {
			r.policy = rulesUnreadable
		}
		for _, x := range routes {
			switch {
			case x.From == p.Name:
				r.out++
				if x.Unavailable == "to" {
					r.outGone++
				}
			case x.To == p.Name:
				r.in++
				if x.Unavailable == "from" {
					r.inGone++
				}
			}
		}
		for _, n := range m.net {
			if n.Name == p.Name {
				r.hostAccess = len(n.HostPorts) + len(n.Internal)
			}
		}
		if m.details != nil {
			r.refusals = 0
			if d, ok := m.details[p.Name]; ok {
				r.refusals = len(d.Denied)
			}
		}
		out = append(out, r)
	}
	return out
}

// ruleSelected is the VM selected in VM Rules.
func (m *dashModel) ruleSelected() (vmRules, bool) {
	rs := m.ruleVMs()
	i := m.viewSel[viewVMRules]
	if i < 0 || i >= len(rs) {
		return vmRules{}, false
	}
	return rs[i], true
}

// ruleLines are the counts of one VM's rules, under the list.
func (m *dashModel) ruleLines(r vmRules) [][2]string {
	if r.pol == nil {
		return [][2]string{{"Policy", "The policy of this VM cannot be read"}}
	}
	n := r.pol.Network
	count := func(k int, one, many string) string { return strconv.Itoa(k) + " " + term.Plural(k, one, many) }
	routes := func(k, gone int, end string) string {
		if !m.netLoaded {
			return "Not read yet"
		}
		s := count(k, "route", "routes")
		if gone > 0 {
			s += fmt.Sprintf(", %d %s unavailable", gone, end)
		}
		return s
	}
	internet := count(len(n.Egress), "destination", "destinations")
	switch {
	case len(n.Egress) == 0:
		internet = "None"
	case n.FullInternet():
		internet = policy.FullInternetNote
	}
	host := "None"
	switch {
	case !m.netLoaded:
		host = "Not read yet"
	case r.hostAccess > 0:
		host = count(r.hostAccess, "port or range", "ports or ranges")
	}
	secrets := "None"
	if len(n.Secrets) > 0 {
		var names []string
		for _, s := range n.Secrets {
			names = append(names, s.Name)
		}
		secrets = strings.Join(names, ", ")
	}
	cmds := "Not allowed"
	if n.HostExec {
		cmds = "Allowed"
	}
	refused := "Not read yet"
	switch {
	case r.state == helperipc.StateStopped:
		refused = "None while stopped"
	case r.refusals == 0:
		refused = "None"
	case r.refusals > 0:
		refused = count(r.refusals, "refusal", "refusals")
	}
	return [][2]string{
		{"Outgoing", routes(r.out, r.outGone, "destination")},
		{"Incoming", routes(r.in, r.inGone, "caller")},
		{"Internet", internet},
		{"Host Access", host},
		{"Secrets", secrets},
		{"Host Commands", cmds},
		{"Refusals", refused},
	}
}

// vmRulesScreen draws VM Rules: the VMs, then the selected VM's rules.
func (m *dashModel) vmRulesScreen(w, room int) []string {
	say := func(s, style string) []string { return []string{m.fit([]seg{{" " + s, style}}, w, false, "")} }
	switch {
	case !m.polLoaded && m.polErr != "":
		return say(m.polErr, term.AnsiYellow)
	case !m.polLoaded:
		return say(m.loading(), "")
	case m.polVMErr != "":
		return say(m.polVMErr, term.AnsiYellow)
	}
	rs := m.ruleVMs()
	if len(rs) == 0 {
		return say("No VMs whose rules this account can read", term.AnsiDim)
	}
	sel := m.viewSel[viewVMRules]
	var cells [][]tcell
	for _, r := range rs {
		style := ""
		switch r.policy {
		case rulesPending, rulesUnreadable:
			style = term.AnsiYellow
		}
		cells = append(cells, []tcell{{app.LabelAndHost(r.label, r.name), term.AnsiBold}, {app.Shown(r.state), ""}, {r.policy, style}})
	}
	var below []string
	const lw = 15
	for _, kv := range m.ruleLines(rs[sel]) {
		label := kv[0]
		for _, part := range wrapText(term.Clean(kv[1]), max(w-3-lw, 10)) {
			below = append(below, m.fit([]seg{{"  " + label + strings.Repeat(" ", lw-len(label)), term.AnsiDim}, {part, ""}}, w, false, ""))
			label = ""
		}
	}
	troom := room
	if room-len(below)-1 >= 4 {
		troom = room - len(below) - 1
	} else {
		below = nil
	}
	out := m.table([]tcol{{head: "VM", mid: true}, {head: "STATE"}, {head: "RULES", last: true}}, cells, sel, w, troom)
	if len(below) > 0 {
		for len(out) < troom {
			out = append(out, "")
		}
		out = append(out, "")
		out = append(out, below...)
	}
	return out
}

// vmRulesKey handles the keys of VM Rules that act on the selected VM.
func (m *dashModel) vmRulesKey(k dashKey) *app.DashAction {
	r, ok := m.ruleSelected()
	if !ok {
		return nil
	}
	v, known := app.VMOfName(m.allVMs, r.name)
	switch {
	case k.code == keyEnter:
		if !known {
			m.say("The VM list does not show "+term.Clean(r.name)+" yet", true)
			return nil
		}
		m.showInMachines(r.name, modeView)
		m.infoSec, m.infoTop = detReach, 0
		return m.openInfo()
	case k.code != keyRune:
		return nil
	case k.r == 'P':
		if !known {
			m.say("The VM list does not show "+term.Clean(r.name)+" yet", true)
			return nil
		}
		return m.applyFromVM(v, modeView)
	case k.r == 's':
		return m.saveRulesAs(r)
	case k.r == 'o':
		return m.showRoutesOf(r.name, modeView)
	}
	return nil
}

// saveRulesAs is s on VM Rules: the VM's rules as a new file in this
// account's policy folder. A file of that name is never replaced.
func (m *dashModel) saveRulesAs(r vmRules) *app.DashAction {
	if !m.mayChange() {
		return nil
	}
	if r.pol == nil {
		m.say("The policy of "+term.Clean(r.name)+" cannot be read. Nothing was saved", true)
		return nil
	}
	text := r.text
	m.askText("File name for the rules of "+term.Clean(r.name)+", or nothing for "+term.Clean(r.name)+".json:", modeView, func(typed string) *app.DashAction {
		if typed == "" {
			typed = r.name
		}
		file, why := safePolicyFile(typed)
		switch {
		case why != "":
			m.say(why, true)
			return nil
		case m.fileTaken(file, app.HomeShort(personalPolicyDir())):
			m.say("A file named "+file+" exists in that folder. Choose another name", true)
			return nil
		}
		cur, ok := m.ruleSelected()
		if !ok || cur.name != r.name || cur.text != text {
			m.say("The rules of "+term.Clean(r.name)+" changed while the name was typed. Nothing was saved", true)
			return nil
		}
		return m.start(&app.DashAction{Req: helperipc.Request{Op: opPolicyWrite}, Argv: []string{file, text, personalPolicyDir()},
			Busy: "saving the rules of " + term.Clean(r.name), Done: "Saved the rules of " + term.Clean(r.name) + " as", Local: true})
	})
	return nil
}

// openVMRules opens Access › VM Rules with the VM name selected, when it
// is listed, and remembers the way back.
func (m *dashModel) openVMRules(name string) *app.DashAction {
	m.pushBack()
	act := m.gotoSection(screenAccess, sectionIndex(screenAccess, "VM Rules"))
	if i := slices.IndexFunc(m.ruleVMs(), func(r vmRules) bool { return r.name == name }); i >= 0 {
		m.viewSel[viewVMRules] = i
	}
	return act
}
