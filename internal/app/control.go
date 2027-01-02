package app

import (
	"fmt"
	"strings"

	"scuro/internal/helperipc"
)

func ControlQuestion(action string, s *helperipc.ControlStatus) string {
	scope := "your VMs"
	if s.All {
		scope = "all VMs on this host, including those of other users"
	}
	var text string
	switch action {
	case helperipc.ControlNetworkBlock:
		text = "Block the network of " + scope + "? Their open connections close, also scuro ssh, scuro exec and forwards. The VMs can still be inspected and stopped."
	case helperipc.ControlNetworkRestore:
		text = "Restore the network of " + scope + "? The rules of each policy still apply. Other blocks and pauses stay active."
	case helperipc.ControlVMsPause:
		text = fmt.Sprintf("Pause %s (%d running)? Their memory and disks do not change. The memory stays in use, and their network connections close.", scope, len(s.VM))
	case helperipc.ControlVMsResume:
		text = "Resume " + scope + "? VMs that were already paused before stay paused. A network block stays active."
	}
	for _, v := range s.VM {
		if v.GPU && action == helperipc.ControlVMsPause {
			text += " GPU work that was already sent can continue."
			break
		}
	}
	if !s.All && (s.HostNetwork || s.HostVMs) {
		text += " A block or pause that root set for all users stays active."
	}
	return text
}

// ControlDone is the result of a change that went through. The dashboard
// shows the same text.
func ControlDone(action string) string {
	switch action {
	case helperipc.ControlNetworkBlock:
		return "Blocked the network of the VMs"
	case helperipc.ControlNetworkRestore:
		return "Removed the network block. Other blocks and pauses stay active"
	case helperipc.ControlVMsPause:
		return "Paused the VMs"
	}
	return "Resumed the VMs. Other blocks and pauses stay active"
}

// NetworkBlockText says which blocks are on the network of a VM.
func NetworkBlockText(blocks []string) string {
	words := map[string]string{helperipc.NetworkBlockHost: "Whole host", helperipc.NetworkBlockUser: "All VMs of the owner", helperipc.NetworkBlockVM: "This VM"}
	var out []string
	for _, b := range blocks {
		out = append(out, words[b])
	}
	return strings.Join(out, ", ")
}

// ControlNetworkText and controlVMText are the state values the CLI and the
// dashboard's Control screen both show.
func ControlNetworkText(s *helperipc.ControlStatus) string {
	if s.TrafficBlocked {
		return "Blocked"
	}
	return "Allowed"
}

func ControlVMText(s *helperipc.ControlStatus) string {
	text := ""
	if s.VMs {
		text = "Requested · "
	}
	if s.HostVMs && !s.VMs {
		text = "Paused by root · "
	}
	if s.Releasing {
		text = "Resume incomplete · "
	}
	paused := 0
	for _, v := range s.VM {
		if v.State == helperipc.StatePaused {
			paused++
		}
	}
	return fmt.Sprintf("%s%d/%d paused", text, paused, len(s.VM))
}

func ControlSummary(s *helperipc.ControlStatus) string {
	if s == nil {
		return "Status unavailable"
	}
	var parts []string
	if s.Releasing {
		parts = append(parts, "VM resume incomplete")
	} else if s.VMs || s.HostVMs {
		pause := "VM pause active"
		for _, v := range s.VM {
			if v.State != helperipc.StatePaused {
				pause = "VM pause incomplete"
				break
			}
		}
		parts = append(parts, pause)
	}
	if s.TrafficBlocked {
		parts = append(parts, "network blocked")
	}
	if s.Problem != "" {
		parts = append(parts, "control error")
	}
	return strings.Join(parts, "; ")
}
