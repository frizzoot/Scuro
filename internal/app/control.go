package app

import (
	"fmt"
	"strings"

	"scuro/internal/helperipc"
)

func ControlQuestion(action string, s *helperipc.ControlStatus) string {
	scope := "your workloads"
	if s.All {
		scope = "the whole host, including other users"
	}
	var text string
	switch action {
	case helperipc.ControlNetworkBlock:
		text = "Block networking for " + scope + "? Existing workload connections close. Management stays available."
	case helperipc.ControlNetworkRestore:
		text = "Restore networking for " + scope + "? Existing network policies still apply. Other active restrictions remain."
	case helperipc.ControlVMsPause:
		text = fmt.Sprintf("Pause VMs for %s (%d live)? Memory and disks stay intact, RAM stays in use, and workload traffic will disconnect.", scope, len(s.VM))
	case helperipc.ControlVMsResume:
		text = "Resume VMs paused by this control for " + scope + "? Previously paused or stopped VMs stay that way. Separate network blocks remain."
	}
	for _, v := range s.VM {
		if v.GPU && action == helperipc.ControlVMsPause {
			text += " Queued GPU work may continue."
			break
		}
	}
	if !s.All && (s.HostNetwork || s.HostVMs) {
		text += " Administrator restrictions will still apply."
	}
	return text
}

// ControlDone is the result of a change that went through. The dashboard
// shows the same text.
func ControlDone(action string) string {
	switch action {
	case helperipc.ControlNetworkBlock:
		return "Blocked workload networking"
	case helperipc.ControlNetworkRestore:
		return "Removed the network block. Other restrictions stay in place"
	case helperipc.ControlVMsPause:
		return "Paused the VMs"
	}
	return "Resumed the VMs. Other restrictions stay in place"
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
		text = "Administrator · "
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
