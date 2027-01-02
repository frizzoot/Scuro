package dashboard

import (
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// The New VM form opens filled in: the installed Debian image, its policy
// and a free label and hostname. It shows a few rows and groups of
// settings. A group's line sums up its settings; Enter opens the group and
// shows each setting as a row of its own. The actions under the groups
// create the VM: Create and Connect starts it and logs in, Create and Start
// starts it, and Save Stopped saves it only.

// The groups and the action line of the form, numbered after its rows.
const (
	nvGroupPolicy = nvRows + iota
	nvGroupResources
	nvGroupStorage
	nvGroupNetwork
	nvGroupAccess
	nvGroupChecks
	nvActions
)

var nvGroupLabels = map[int]string{
	nvGroupPolicy:    "Policy",
	nvGroupResources: "Resources",
	nvGroupStorage:   "Storage",
	nvGroupNetwork:   "Network",
	nvGroupAccess:    "Access",
	nvGroupChecks:    "Checks",
}

// nvGroupRows are the settings each group shows when it is open.
var nvGroupRows = map[int][]int{
	nvGroupPolicy:    {nvTemplate, nvExport},
	nvGroupResources: {nvCPU, nvMemory, nvGPU},
	nvGroupStorage:   {nvVault, nvReuseVault, nvScratch},
	nvGroupNetwork:   {nvInternet, nvSources},
	nvGroupAccess:    {nvLogin},
	nvGroupChecks:    {nvSettings, nvCapacity},
}

// nvTopItems are the lines of the form when every group is closed.
var nvTopItems = []int{nvLabel, nvHostname, nvProject, nvImage, nvGroupPolicy, nvGroupResources,
	nvGroupStorage, nvGroupNetwork, nvGroupAccess, nvGroupChecks, nvActions}

// nvDefaultImage is the image a new VM starts from when nothing else asked
// for one.
const nvDefaultImage = "debian"

func nvIsGroup(item int) bool { return item >= nvGroupPolicy && item < nvActions }

// nvGroupOf is the group that holds setting row, or -1.
func nvGroupOf(row int) int {
	for g, rows := range nvGroupRows {
		if slices.Contains(rows, row) {
			return g
		}
	}
	return -1
}

// nvOpen reports whether group g shows its settings: it was opened, or it
// holds the selected setting.
func (m *dashModel) nvOpen(g int) bool {
	return m.nv.open[g] || nvGroupOf(m.nv.sel) == g
}

// nvToggle opens or closes group g. Closing it selects the group line.
func (m *dashModel) nvToggle(g int, open bool) {
	if m.nv.open == nil {
		m.nv.open = map[int]bool{}
	}
	m.nv.open[g] = open
	if !open && nvGroupOf(m.nv.sel) == g {
		m.nv.sel = g
	}
}

// nvAct is one action of the form.
type nvAct struct {
	key            rune
	label, short   string // short: in a narrow window
	start, connect bool
}

var (
	nvActConnect = nvAct{'c', "Create and Connect", "Connect", true, true}
	nvActStart   = nvAct{'y', "Create and Start", "Start", true, false}
	nvActSave    = nvAct{'s', "Save Stopped", "Save", false, false}
)

// nvActs are the actions the form offers. Create and Connect is left out
// when no SSH login can work: the form never turns SSH on by itself.
func (m *dashModel) nvActs() []nvAct {
	if m.nvConnectWhy() != "" {
		return []nvAct{nvActStart, nvActSave}
	}
	if !m.nvLoginConfirmed() || m.nvVaultLogin() {
		// A port other than 22 or 2222 may not be SSH, and a restored vault
		// may refuse every key of this host: Connect stays available as a
		// deliberate choice, but Start leads.
		return []nvAct{nvActStart, nvActConnect, nvActSave}
	}
	return []nvAct{nvActConnect, nvActStart, nvActSave}
}

// nvActIndex is the place of the selected action in nvActs. The selection
// follows the action and not the place, because the order can change.
func (m *dashModel) nvActIndex() int {
	return max(slices.IndexFunc(m.nvActs(), func(a nvAct) bool { return a.key == m.nv.act }), 0)
}

// nvPickAct selects action i. The first action is the default one: it is
// stored as 0, so that the form can still choose another default.
func (m *dashModel) nvPickAct(i int) {
	acts := m.nvActs()
	m.nv.act = 0
	if i = min(i, len(acts)-1); i > 0 {
		m.nv.act = acts[i].key
	}
}

// nvLoginConfirmed reports whether the new VM's policy opens a known SSH
// port (22 or 2222) to this host.
func (m *dashModel) nvLoginConfirmed() bool {
	p, _, err := m.compose()
	if err != nil {
		return false
	}
	_, ok := app.LoginPort(hostPortsOf(p))
	return ok
}

// sshClient reports whether the ssh client is installed. Tests replace it.
var sshClient = func() bool { _, err := exec.LookPath("ssh"); return err == nil }

// nvSSHClient is sshClient, read again at most every two seconds: the form
// is drawn many times a second.
func (m *dashModel) nvSSHClient() bool {
	if now := m.clockNow(); m.nv.sshAt.IsZero() || now.Sub(m.nv.sshAt).Abs() > 2*time.Second {
		m.nv.sshAt, m.nv.sshOK = now, sshClient()
	}
	return m.nv.sshOK
}

// nvConnectWhy says why the new VM cannot be logged in to once it starts,
// or "" when it can.
func (m *dashModel) nvConnectWhy() string {
	p, _, err := m.compose()
	if err != nil {
		return "" // the blocker says why nothing can be saved
	}
	if sshPortFor(hostPortsOf(p)) == 0 {
		return "The policy does not let this host reach SSH"
	}
	if !m.nvSSHClient() {
		return "The SSH client is not installed on this host"
	}
	return ""
}

// hostPortsOf are the ports of a VM that its policy lets this host reach.
func hostPortsOf(p *policy.Policy) []int { return app.HostPorts(p) }

// sshPortFor is the port scuro ssh logs in on, else 0.
func sshPortFor(ports []int) int {
	port, _ := app.LoginPort(ports)
	return port
}

// nvAutoLabel gives the form the first free label made from base, such as
// Debian, then Debian 2: no VM has the label, and its hostname is free. A
// label typed in is never replaced.
func (m *dashModel) nvAutoLabel(base string) {
	f := &m.nv
	if !f.labelAuto || base == "" {
		return
	}
	words := strings.FieldsFunc(base, func(r rune) bool { return r == '-' || r == '_' || r == '.' })
	for i, w := range words {
		words[i] = strings.ToUpper(w[:1]) + w[1:]
	}
	stem := strings.Join(words, " ")
	for n := 1; n <= 200; n++ {
		label := stem
		if n > 1 {
			label = fmt.Sprintf("%s %d", stem, n)
		}
		if policy.CheckLabel(label) != nil {
			return
		}
		if m.labelInUse(label) || m.nvHostTaken(policy.HostnameCandidate(label, 1)) {
			continue
		}
		before := m.nvHost()
		f.label = label
		f.autoHost = m.nvSuggest()
		if m.nvHost() != before {
			f.reuseVault = false
		}
		return
	}
}

// labelInUse reports whether a VM shows label.
func (m *dashModel) labelInUse(label string) bool {
	return slices.ContainsFunc(m.allVMs, func(v helperipc.VMInfo) bool {
		return v.Label == label || (v.Label == "" && v.Name == label)
	})
}

// nvGroupValue is how a group's line reads: its settings in short, a note
// and a style.
func (m *dashModel) nvGroupValue(g int) (value, note, style string) {
	f := m.nv
	switch g {
	case nvGroupPolicy:
		value, note, style = m.nvValue(nvTemplate)
		if t := f.tmpl; t != nil && f.policyProblem == "" {
			if m.nvOverrides(t) {
				return value, "Personal copy, used in place of the installed policy: " + term.Clean(t.Path), term.AnsiYellow
			}
			if f.save {
				note += ". Export File: " + term.Clean(m.nvHost()) + ".json"
			}
		}
		return value, note, style
	case nvGroupResources:
		value = fmt.Sprintf("%d %s · %s Memory", f.vcpus, term.Plural(f.vcpus, "vCPU", "vCPUs"), term.SizeMiB(f.memMiB))
		if len(f.gpu) > 0 || f.gpuCard != "" {
			return value + " · GPU " + f.gpuLabel, "The card is given to the VM while it runs", term.AnsiYellow
		}
		return value, "", ""
	case nvGroupStorage:
		return m.nvStorageSummary()
	case nvGroupNetwork:
		value, note, style = m.nvValue(nvInternet)
		if warn := m.nvNeedsWarning(); warn != "" && strings.Contains(warn, "installs from") {
			style = term.AnsiYellow
		}
		return value, note, style
	case nvGroupAccess:
		return m.nvAccessSummary()
	case nvGroupChecks:
		v, _, st := m.nvValue(nvSettings)
		c, _, _ := m.nvValue(nvCapacity)
		return v + " · Capacity " + c, "", st
	}
	return "", "", ""
}

// nvOverrides reports whether template t is a personal copy that is used in
// place of an installed policy of the same file name.
func (m *dashModel) nvOverrides(t *app.PolFile) bool {
	if strings.HasPrefix(t.Path, app.SystemPolicyDir+"/") {
		return false
	}
	return slices.ContainsFunc(m.polFiles, func(pf app.PolFile) bool {
		return pf.File == t.File && strings.HasPrefix(pf.Path, app.SystemPolicyDir+"/")
	})
}

// nvStorageSummary says what the VM keeps after a stop and what it does not,
// and whether each disk is encrypted.
func (m *dashModel) nvStorageSummary() (value, note, style string) {
	f := m.nv
	p, _, err := m.compose()
	if err != nil {
		return "Unknown", term.Clean(err.Error()), term.AnsiYellow
	}
	var parts []string
	switch {
	case f.vaultMiB == 0:
		parts = append(parts, "No Vault")
	case p.Resources.VaultSeal == policy.VaultSealOff:
		parts, style = append(parts, term.SizeMiB(f.vaultMiB)+" Vault, Not Encrypted"), term.AnsiYellow
	default:
		parts = append(parts, term.SizeMiB(f.vaultMiB)+" Encrypted Vault")
	}
	if f.reuseVault && f.vaultMiB > 0 {
		parts[0] = "Kept Vault Attached"
		style = term.AnsiYellow
	}
	switch {
	case f.scratch == 0:
	case p.Resources.ScratchEncryption == policy.ScratchEncryptOff:
		parts, style = append(parts, term.SizeMiB(f.scratch)+" Scratch, Not Encrypted"), term.AnsiYellow
	default:
		parts = append(parts, term.SizeMiB(f.scratch)+" Scratch")
	}
	if im, ok := m.nvImageInfo(); ok && ((im.NeedsVault && f.vaultMiB == 0) || (im.NeedsScratch && f.scratch == 0)) {
		style, note = term.AnsiYellow, "The image needs more storage"
	}
	return strings.Join(parts, " · "), note, style
}

// nvAccessSummary lists what reaches the VM and what it reaches beyond the
// Internet setting: the broadest grants first, so a cut line never hides
// them. It names hosts, VMs and secrets only, never a verdict.
func (m *dashModel) nvAccessSummary() (value, note, style string) {
	p, _, err := m.compose()
	if err != nil {
		return "Unknown", term.Clean(err.Error()), term.AnsiYellow
	}
	n := p.Network
	var parts []string
	broad := false
	if len(n.Secrets) > 0 {
		parts, broad = append(parts, fmt.Sprintf("%d %s", len(n.Secrets), term.Plural(len(n.Secrets), "Credential", "Credentials"))), true
	}
	if len(n.HostServices) > 0 {
		parts, broad = append(parts, fmt.Sprintf("%d Host %s", len(n.HostServices), term.Plural(len(n.HostServices), "Service", "Services"))), true
	}
	if n.HostExec {
		cmds := "Host Commands"
		if im, ok := m.nvImageInfo(); ok && im.NeedsVault {
			cmds = "Host Commands As Root"
		}
		parts, broad = append(parts, cmds), true
	}
	others := slices.ContainsFunc(n.Listen, func(l policy.Listen) bool {
		return slices.ContainsFunc(l.From, func(s string) bool { return s != policy.PeerHost })
	})
	if others {
		parts, broad = append(parts, "Connections From Other VMs"), true
	}
	if k := len(n.Routes) + len(n.Remote); k > 0 {
		parts, broad = append(parts, fmt.Sprintf("Reaches %d %s", k, term.Plural(k, "VM", "VMs"))), true
	}
	for _, port := range hostPortsOf(p) {
		if port == 22 {
			parts = append(parts, "SSH From This Host")
		} else {
			parts = append(parts, fmt.Sprintf("Port %d From This Host", port))
		}
	}
	if len(hostPortsOf(p)) == 0 {
		parts = append(parts, "No Incoming Ports From This Host")
	}
	if !others {
		parts = append(parts, "No Other VM Connections")
	}
	if m.nvVaultLogin() {
		style = term.AnsiYellow
	}
	if broad {
		style = term.AnsiYellow
		note = "Review the policy with v"
	}
	return strings.Join(parts, " · "), note, style
}

// nvNotes say what follows from the settings: the first start, and what a
// stop keeps and clears.
func (m *dashModel) nvNotes() []string {
	f := m.nv
	var notes []string
	if im, ok := m.nvImageInfo(); ok && im.NeedsVault && !f.reuseVault {
		notes = append(notes, "The first start installs the system. This takes several minutes.")
	}
	var stop []string
	im, _ := m.nvImageInfo()
	p, _, err := m.compose()
	switch {
	case im.Boot == "disk" && err == nil && p.Boot.Disk == policy.DiskEphemeral:
		stop = append(stop, "Each start uses a fresh copy of the imported disk. A stop deletes the copy.")
	case im.Boot == "disk":
		// The VM's own disk stays until the VM is removed, vault or not.
		stop = append(stop, "The imported disk keeps changes after a stop.")
	case f.vaultMiB > 0:
		stop = append(stop, "Files in the vault stay after a stop.")
	default:
		stop = append(stop, "No files stay after a stop.")
	}
	if f.scratch > 0 {
		stop = append(stop, "A stop clears the scratch disk.")
	}
	return append(notes, strings.Join(stop, " "))
}

// nvActsLine draws the actions, the selected one reversed when the action
// line is selected, and records where each one is for the mouse.
func (m *dashModel) nvActsLine(w int) string {
	acts := m.nvActs()
	selected := m.nvActIndex()
	segs := []seg{{"  ", ""}}
	m.nv.actX = m.nv.actX[:0]
	x := 2
	ready, shortage := m.nvBlocker() == "", m.nvShortage() != ""
	short := 2
	for _, a := range acts {
		short += textCells(a.label) + 6
	}
	for i, a := range acts {
		text := "[ " + a.label + " ]"
		if short > w {
			text = "[ " + a.short + " ]"
		}
		style := term.AnsiBold
		switch {
		case m.nv.sel == nvActions && i == selected:
			style = stRev
		case !ready, a.start && shortage:
			style = term.AnsiDim
		}
		m.nv.actX = append(m.nv.actX, [2]int{x, x + textCells(text)})
		segs = append(segs, seg{text, style}, seg{"  ", ""})
		x += textCells(text) + 2
	}
	return m.fit(segs, w, false, "")
}

// nvActKey runs an action.
func (m *dashModel) nvActKey(a nvAct) *app.DashAction {
	if a.connect {
		if why := m.nvConnectWhy(); why != "" {
			m.say("Create and Connect is not available. "+why, true)
			return nil
		}
	}
	return m.nvSave(a.start, a.connect)
}

// nvClickAction runs or selects the action under column x of the action
// line: a click on the selected one runs it.
func (m *dashModel) nvClickAction(x int) *app.DashAction {
	for i, r := range m.nv.actX {
		if x < r[0] || x >= r[1] {
			continue
		}
		if m.nv.sel == nvActions && m.nvActIndex() == i {
			return m.key(dashKey{code: keyEnter})
		}
		m.nv.sel = nvActions
		m.nvPickAct(i)
		return nil
	}
	m.nv.sel = nvActions
	return nil
}
