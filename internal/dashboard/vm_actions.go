package dashboard

import (
	"slices"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// The actions on one VM (Machines list and Details), defined once. The key
// dispatch, the "needs a running VM" refusals, the confirmation, the key line
// at the bottom and the help text all read this table, so a key cannot be
// offered in one place and behave differently in another.

// How a VM must be for an action to apply.
const (
	needRunning = "running"
	needLive    = "running or paused"
	needStopped = "stopped"
)

// confirmLevel is how much care an action asks for.
type confirmLevel int

const (
	confirmNone   confirmLevel = iota // runs at once
	confirmAsk                        // y/N question
	confirmDanger                     // y/N question, drawn in red: cannot be undone
)

// vmAction is one key on a VM.
type vmAction struct {
	key   rune
	label string // as in the key line and help: "Stop"
	short string // shorter label for narrow windows ("" = label)
	help  string // the help line
	needs string // needRunning, needLive, needStopped
	level confirmLevel
	hint  int // 0: not in the key line; higher is dropped first when the window is narrow
	// build makes the request for VM v from the shared changes (actions.go),
	// and the question when the level asks for one. It may return a different
	// request for the same key depending on the VM (pause or resume).
	build func(v helperipc.VMInfo, name string) (a app.DashAction, question string)
}

// vmActions are the keys that act on the selected VM, in help order.
var vmActions = []vmAction{
	{key: 'b', label: "Start", help: "Start a Stopped Saved VM", needs: needStopped, hint: 1,
		build: func(v helperipc.VMInfo, name string) (app.DashAction, string) {
			// Start the definition the row shows, not one saved since.
			a, q := app.ChangeStartSaved(v.Name).Dash()
			a.Req.ExpectedDefinition = v.Definition
			return a, q
		}},
	{key: 'p', label: "Pause/Resume", short: "Pause", help: "Pause a Running VM or Resume a Paused VM", needs: needLive, hint: 1,
		build: func(v helperipc.VMInfo, name string) (app.DashAction, string) {
			if app.State(v) == helperipc.StatePaused {
				return app.ChangeResume(v.Name).Dash()
			}
			return app.ChangePause(v.Name).Dash()
		}},
	{key: 's', label: "Stop", help: "Request Shutdown, Power Off if It Fails", needs: needLive, level: confirmAsk, hint: 1,
		build: func(v helperipc.VMInfo, name string) (app.DashAction, string) {
			return app.ChangeStop(v.Name, false, 0).Dash()
		}},
	{key: 'S', label: "Force Stop", help: "Power Off Immediately Without a Clean Shutdown", needs: needLive, level: confirmDanger,
		build: func(v helperipc.VMInfo, name string) (app.DashAction, string) {
			return app.ChangeStop(v.Name, true, 0).Dash()
		}},
	{key: 'r', label: "Restart", help: "Stop and Start Again (Asks First)", needs: needLive, level: confirmAsk, hint: 2,
		build: func(v helperipc.VMInfo, name string) (app.DashAction, string) {
			// Only the boot on screen is restarted.
			c := app.ChangeRestart(v.Name, false, 0)
			c.Req.ExpectedInstance = v.Instance
			return c.Dash()
		}},
	{key: 'N', label: "Block/Restore Network", help: "Block the Network of This VM, or Restore It", needs: needLive, level: confirmAsk,
		build: func(v helperipc.VMInfo, name string) (app.DashAction, string) {
			return app.ChangeVMNetwork(v, !networkBlocked(v)).Dash()
		}},
	{key: 'd', label: "Remove", help: "Remove the Saved VM and Keep Its Storage", needs: needStopped, level: confirmDanger,
		build: func(v helperipc.VMInfo, name string) (app.DashAction, string) {
			return app.ChangeRemoveVM(v.Name).Dash()
		}},
}

// vmActionFor finds the action of a key.
func vmActionFor(r rune) (vmAction, bool) {
	for _, a := range vmActions {
		if a.key == r {
			return a, true
		}
	}
	return vmAction{}, false
}

// fits says whether a VM in state st is in the state the action needs.
func (a vmAction) fits(st string) bool {
	switch a.needs {
	case needRunning:
		return st == helperipc.StateRunning
	case needLive:
		return st == helperipc.StateRunning || st == helperipc.StatePaused
	case needStopped:
		return st == helperipc.StateStopped
	}
	return true
}

// actionEntry is one line of the actions menu: a key of the selected VM, the
// group it is listed under, and what it takes for the VM.
type actionEntry struct {
	group, label, key, note string
	fits                    func(v helperipc.VMInfo) bool
	danger                  bool
}

func stateIn(states ...string) func(helperipc.VMInfo) bool {
	return func(v helperipc.VMInfo) bool {
		for _, s := range states {
			if app.State(v) == s {
				return true
			}
		}
		return false
	}
}

func canAttest(v helperipc.VMInfo) bool {
	return app.State(v) == helperipc.StateRunning && !v.NoAgent && v.TPM == "measured"
}

// networkBlocked reports whether v has a network block of its own.
func networkBlocked(v helperipc.VMInfo) bool {
	return slices.Contains(v.NetworkBlocks, helperipc.NetworkBlockVM)
}

// actionEntries lists every key on a VM by group. Only the entries that fit
// the VM's state are shown, so the menu never offers what would be refused.
var actionEntries = []actionEntry{
	{"Inspect", "Details", "i", "Overview, Live View, Reach, Security, Resources and Logs", nil, false},
	{"Inspect", "Live View", "w", "Use, Requests and Console Log While They Change", stateIn(helperipc.StateRunning, helperipc.StatePaused), false},
	{"Inspect", "Console Log", "l", "Recent Console Output", nil, false},
	{"Inspect", "Attest", "t", "Verify Measured Boot", canAttest, false},
	{"Inspect", "VM Rules", "v", "What This VM Can Do Now, in Access", nil, false},
	{"Connect", "Open Terminal", "o", "Log In Over SSH in This Terminal", func(v helperipc.VMInfo) bool {
		return app.State(v) == helperipc.StateRunning && sshPortFor(v.HostPorts) != 0
	}, false},
	{"Connect", "Start and Connect", "o", "Start, Then Log In Over SSH", func(v helperipc.VMInfo) bool {
		return app.State(v) == helperipc.StateStopped && sshPortFor(v.HostPorts) != 0
	}, false},
	{"Connect", "Open Shell", "O", "A Shell Through the Guest Agent, Without SSH", canShell, false},
	{"Connect", "Forwards", "f", "Ports Shared With This Host", nil, false},
	{"Lifecycle", "Start", "b", "Start Saved VM", stateIn(helperipc.StateStopped), false},
	{"Lifecycle", "Pause", "p", "Pause Running VM", stateIn(helperipc.StateRunning), false},
	{"Lifecycle", "Resume", "p", "Resume Paused VM", stateIn(helperipc.StatePaused), false},
	{"Lifecycle", "Stop", "s", "Request Shutdown, Power Off if It Fails", stateIn(helperipc.StateRunning, helperipc.StatePaused), false},
	{"Lifecycle", "Restart", "r", "Stop and Start Again", stateIn(helperipc.StateRunning, helperipc.StatePaused), false},
	{"Lifecycle", "Force Stop", "S", "Stop at Once, No Clean Shutdown", stateIn(helperipc.StateRunning, helperipc.StatePaused), true},
	{"Lifecycle", "Block Network", "N", "Block the Network of This VM", func(v helperipc.VMInfo) bool {
		return stateIn(helperipc.StateRunning, helperipc.StatePaused)(v) && !networkBlocked(v)
	}, false},
	{"Lifecycle", "Restore Network", "N", "End the Network Block of This VM", networkBlocked, false},
	{"Configure", "Clone", "c", "Copy Settings, New Empty Storage", nil, false},
	{"Configure", "Edit Label", "R", "Change the Label, Keep the Hostname", nil, false},
	{"Configure", "Apply Policy File", "P", "Choose a Policy File, Review, Then Apply", nil, false},
	{"Remove", "Remove", "d", "Remove Definition, Keep Storage", stateIn(helperipc.StateStopped), true},
}

// openActions is the actions menu (a) for the selected VM. A choice runs the
// same key as pressing it, so it asks the same questions and checks the same
// things.
func (m *dashModel) openActions() *app.DashAction {
	v, ok := m.selected()
	if !ok {
		m.say("No VM selected", true)
		return nil
	}
	var items []menuItem
	for _, e := range actionEntries {
		if e.fits == nil || e.fits(v) {
			items = append(items, menuItem{label: e.label, note: e.note, group: e.group, key: e.key, danger: e.danger})
		}
	}
	name := v.Name
	m.askMenu("Actions for "+term.Clean(name), items, 0, modeList, func(i int) *app.DashAction {
		cur, ok := m.selected()
		if !ok || cur.Name != name {
			m.say(term.Clean(name)+" is no longer selected. Nothing was done", true)
			return nil
		}
		return m.rune(rune(items[i].key[0]))
	})
	return nil
}
