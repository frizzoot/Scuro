package dashboard

import (
	"fmt"
	"strings"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

func (m *dashModel) controlResult(r dashResult) *app.DashAction {
	if r.act.Req.All != m.controlAll {
		return nil
	}
	if r.resp != nil && r.resp.Control != nil {
		m.control = r.resp.Control
		m.controlErr = ""
	}
	switch {
	case r.err != nil:
		m.controlErr = "Cannot reach the daemon: " + term.Clean(r.err.Error())
	case r.resp == nil:
		m.controlErr = "The daemon did not send the control status"
	case r.resp.Error != "":
		m.controlErr = term.Clean(r.resp.Error)
	case r.resp.Control == nil:
		m.controlErr = "The daemon is too old for the network block and VM pause. Install the current version of Scuro"
	}
	if r.act.Req.Op == helperipc.OpControl {
		m.busy = ""
		if m.controlErr != "" {
			m.say(m.controlErr, true)
		} else {
			m.sayResult(r.act.Done, false)
		}
		// Refresh from the daemon after each change.
		return &app.DashAction{Req: helperipc.Request{Op: helperipc.OpControlStatus, All: m.controlAll}}
	}
	return nil
}

func (m *dashModel) controlSettingsKey(k dashKey) *app.DashAction {
	k, handled, act := m.globalKey(k)
	if handled {
		return act
	}
	switch k.code {
	case keyUp, keyDown, keyPgUp, keyPgDn, keyHome, keyEnd:
		moveSel(&m.controlSel, 3, k.code)
	case keyEnter:
		if m.controlSel == 0 {
			if !m.admin {
				m.say("Whole Host requires root (run with sudo). The scope stays My VMs", true)
				return nil
			}
			m.askMenu("Control Scope", []menuItem{{label: "My VMs", note: "Only the VMs of This User"}, {label: "Whole Host", note: "The VMs of All Users"}}, boolInt(m.controlAll), modeSettings, func(i int) *app.DashAction {
				m.controlAll = i == 1
				m.control = nil
				m.controlErr = ""
				return &app.DashAction{Req: helperipc.Request{Op: helperipc.OpControlStatus, All: m.controlAll}}
			})
			return nil
		}
		if !m.mayChange() {
			return nil
		}
		if m.control == nil || m.control.All != m.controlAll {
			m.say("The control status is not known yet. Wait for the next refresh", true)
			return &app.DashAction{Req: helperipc.Request{Op: helperipc.OpControlStatus, All: m.controlAll}}
		}
		if !m.control.Durable {
			m.say("The daemon has no state directory, so it cannot keep a network block or VM pause", true)
			return nil
		}
		action := helperipc.ControlNetworkBlock
		done := app.ControlDone(helperipc.ControlNetworkBlock)
		if m.controlSel == 1 && m.control.Network {
			action = helperipc.ControlNetworkRestore
			done = app.ControlDone(helperipc.ControlNetworkRestore)
		}
		if m.controlSel == 2 {
			action = helperipc.ControlVMsPause
			done = app.ControlDone(helperipc.ControlVMsPause)
			if m.control.VMs {
				action = helperipc.ControlVMsResume
				done = app.ControlDone(helperipc.ControlVMsResume)
			}
		}
		if m.controlSel == 2 && m.control.Releasing {
			m.askMenu("Resume Incomplete", []menuItem{{label: "Retry Resume", note: "Resume the remaining VMs. Traffic stays blocked until all VMs resume"}, {label: "Pause VMs Again", note: "Pause the VMs That Already Resumed"}}, 0, modeSettings, func(i int) *app.DashAction {
				if i == 1 {
					return m.confirmControlAction(helperipc.ControlVMsPause, app.ControlDone(helperipc.ControlVMsPause))
				}
				return m.confirmControlAction(helperipc.ControlVMsResume, app.ControlDone(helperipc.ControlVMsResume))
			})
			return nil
		}
		return m.confirmControlAction(action, done)
	case keyRune:
		switch k.r {
		case 'm':
			m.openMessages()
		}
	}
	return nil
}

func (m *dashModel) confirmControlAction(action, done string) *app.DashAction {
	a, _ := app.ChangeControl(action, m.controlAll).Dash()
	a.Done = done
	m.mode, m.confirm, m.confirmBack, m.promptDanger = modeConfirm, &a, modeSettings, false
	m.prompt = app.ControlQuestion(action, m.control) + " [y/N]"
	return nil
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func (m *dashModel) controlSettingsScreen(w, room int) []string {
	scope := "My VMs"
	if m.controlAll {
		scope = "Whole Host"
	}
	scopeAction := "Root Only"
	if m.admin {
		scopeAction = "Change Scope"
	}
	networkAction, vmAction := "Read Status", "Read Status"
	networkStyle, vmStyle := term.AnsiDim, term.AnsiDim
	network, vms := "Loading...", "Loading..."
	if s := m.control; s != nil {
		networkAction, vmAction = "Block Networking", "Pause VMs"
		network = app.ControlNetworkText(s)
		networkStyle, vmStyle = term.AnsiGreen, term.AnsiBrightCyan
		if s.TrafficBlocked {
			networkStyle = term.AnsiYellow
			networkAction = "Add Network Block"
		}
		if s.Network {
			networkAction = "Restore Networking"
		}
		vms = app.ControlVMText(s)
		if s.VMs || s.HostVMs || s.Releasing {
			vmStyle = term.AnsiYellow
		}
		if s.VMs {
			vmAction = "Resume VMs"
		}
		if s.Releasing {
			vmAction = "Review Resume"
		}
	}
	if m.readOnly {
		networkAction, vmAction = "View Only", "View Only"
	}
	rows := [][]tcell{
		{{"Scope", term.AnsiBold}, {scope, term.AnsiBrightCyan}, {scopeAction, ""}},
		{{"Networking", term.AnsiBold}, {network, networkStyle}, {networkAction, ""}},
		{{"VMs", term.AnsiBold}, {vms, vmStyle}, {vmAction, ""}},
	}
	var notes []seg
	if m.controlErr != "" {
		notes = append(notes, seg{m.controlErr, term.AnsiRed})
	}
	if s := m.control; s != nil {
		if s.HostNetwork || s.HostVMs {
			notes = append(notes, seg{"A network block or pause that root set for all users stays active.", term.AnsiYellow})
		}
		if s.Problem != "" {
			notes = append(notes, seg{s.Problem, term.AnsiRed})
		}
		if s.Unknown > 0 {
			notes = append(notes, seg{fmt.Sprintf("%d %s an unknown owner. Whole Host includes them (root only).", s.Unknown, term.Plural(s.Unknown, "VM has", "VMs have")), term.AnsiYellow})
		}
		hasGPU := false
		for _, v := range s.VM {
			if v.Problem != "" {
				notes = append(notes, seg{v.Name + ": " + v.Problem, term.AnsiRed})
			}
			hasGPU = hasGPU || v.GPU
		}
		if hasGPU {
			notes = append(notes, seg{"GPU work that was already sent can continue while the VM CPUs are paused.", term.AnsiYellow})
		}
	}
	notes = append(notes, seg{"A network block also stops SSH, commands and forwards from this host. The VMs can still be inspected and stopped.", term.AnsiDim},
		seg{"A pause keeps memory and disks. Paused VMs still use RAM. A pause is not a backup.", term.AnsiDim},
		seg{"Resume does not end a network block.", term.AnsiDim})
	caption := "Each change asks for confirmation."
	if m.readOnly {
		caption = "Read-only mode. Changes are disabled."
	}
	head := []string{m.fit([]seg{{" " + caption, term.AnsiDim}}, w, false, ""), ""}
	head = append(head, m.table([]tcol{{head: "CONTROL"}, {head: "STATUS"}, {head: "ACTION", drop: 1, last: true}}, rows, m.controlSel, w, room-2)...)
	head = append(head, "")
	for _, note := range notes {
		for _, line := range wrapText(term.Clean(strings.TrimSpace(note.s)), max(w-2, 1)) {
			head = append(head, m.fit([]seg{{" " + line, note.style}}, w, false, ""))
		}
	}
	return head
}
