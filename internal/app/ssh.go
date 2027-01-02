package app

import (
	"os"
	"slices"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

const (
	SSHBlockBegin = "# >>> scuro: VMs as NAME.scuro (scuro ssh -setup) >>>"
	SSHBlockEnd   = "# <<< scuro <<<"
)

// HostPorts are the guest ports that p lets this host reach.
func HostPorts(p *policy.Policy) []int {
	var ports []int
	for _, l := range p.Network.Listen {
		if slices.Contains(l.From, policy.PeerHost) && !slices.Contains(ports, l.Port) {
			ports = append(ports, l.Port)
		}
	}
	return ports
}

// PortsHidden reports whether v lists no host ports because it belongs to
// another user. The daemon shows them only to the owner and root.
func PortsHidden(v helperipc.VMInfo) bool {
	uid := os.Getuid()
	return len(v.HostPorts) == 0 && uid != 0 && v.OwnerUID != nil && *v.OwnerUID != uid
}

// LoginPort is the port a login uses when none was chosen: the first of
// policy.LoginPorts, which are SSH ports (confirmed). Otherwise it is the only port this host
// may reach, which is a guess (not confirmed), else 0. A login is offered
// by default only on a confirmed port; a guess needs an explicit choice.
func LoginPort(ports []int) (port int, confirmed bool) {
	for _, want := range policy.LoginPorts {
		if slices.Contains(ports, want) {
			return want, true
		}
	}
	if len(ports) == 1 {
		return ports[0], false
	}
	return 0, false
}
