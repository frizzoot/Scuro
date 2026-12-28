// Package router is the host side of every guest connection. A guest sends
// one connect request per stream over vsock; the router identifies the VM by
// the hypervisor-assigned peer CID, checks the request against that VM's
// policy, resolves names itself, refuses any address in netrules, and only
// then dials and splices bytes.
package router

import (
	"net/netip"
	"strings"

	"scuro/internal/netrules"
	"scuro/internal/policy"
)

// normalizeHost lowercases an ASCII host name and strips one trailing dot.
// It returns "" for anything that is not plain ASCII, so internationalized
// or look-alike names never match a rule by accident.
func normalizeHost(h string) string {
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return ""
	}
	b := []byte(h)
	for i, c := range b {
		switch {
		case c >= 'A' && c <= 'Z':
			b[i] = c + ('a' - 'A')
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '.':
		default:
			return ""
		}
	}
	for _, l := range strings.Split(string(b), ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return ""
		}
	}
	return string(b)
}

// hostMatches reports whether a normalized host matches a policy host rule.
// "*.example.com" matches names strictly below example.com, not example.com
// itself.
func hostMatches(rule, host string) bool {
	if rule == policy.AnyHost {
		return true
	}
	if suffix, ok := strings.CutPrefix(rule, "*."); ok {
		return strings.HasSuffix(host, "."+suffix)
	}
	return rule == host
}

func hasPort(ports []int, port int) bool {
	for _, p := range ports {
		if p == port {
			return true
		}
	}
	return false
}

// hostAccess says how p lets the VM connect to the named host:port: "" (not
// at all), policy.AccessFull (an opaque splice) or policy.AccessReadOnly (the
// router inspects every request). A full rule beats a read_only one.
func hostAccess(p *policy.Policy, host string, port int) string {
	if host == policy.HostDomain {
		// This machine is reached only through host_services, never through a
		// wildcard or a name rule.
		if _, ok := hostService(p, port); ok {
			return policy.AccessFull
		}
		return ""
	}
	access := ""
	for _, e := range p.Network.Egress {
		if e.Host == "" || !hostMatches(e.Host, host) || !hasPort(e.Ports, port) {
			continue
		}
		if e.Access == policy.AccessReadOnly {
			access = policy.AccessReadOnly
		} else {
			return policy.AccessFull
		}
	}
	return access
}

// HostAccess is how p lets a VM connect to host:port, "" when it does not.
// host is a normalized name (NormalizeHost).
func HostAccess(p *policy.Policy, host string, port int) string { return hostAccess(p, host, port) }

// SendsCredential reports whether the router puts a stored secret of p into
// requests to host, a normalized name.
func SendsCredential(p *policy.Policy, host string) bool { return len(secretsFor(p, host)) > 0 }

// NormalizeHost is host as the router compares it, or "" when it is not a
// valid name.
func NormalizeHost(host string) string { return normalizeHost(host) }

// hostRefused says why p does not let the VM connect to host:port, for the
// operator. host is normalized, and "" for a name that is not valid.
func hostRefused(p *policy.Policy, host string, port int) Cause {
	if host == "" {
		return NameNotAllowed
	}
	if host != policy.HostDomain {
		for _, e := range p.Network.Egress {
			if e.Host != "" && hostMatches(e.Host, host) && !hasPort(e.Ports, port) {
				return PortNotInRule
			}
		}
	}
	return NoRule
}

// hostService returns the host_services entry for port, if the policy has one.
func hostService(p *policy.Policy, port int) (policy.HostService, bool) {
	for _, h := range p.Network.HostServices {
		if h.Port == port {
			return h, true
		}
	}
	return policy.HostService{}, false
}

// hostServiceAddr is the local address a host_services entry points at.
func hostServiceAddr(h policy.HostService) (netip.Addr, bool) {
	if h.Address == "" {
		return netip.MustParseAddr("127.0.0.1"), true
	}
	a, err := netip.ParseAddr(h.Address)
	return a.Unmap(), err == nil
}

// allowAddr reports whether p lets the VM connect to an IP literal. Only
// cidr rules apply; a host rule never authorizes a bare address. An address
// in the default-blocked ranges needs a cidr rule with "internal": true, and
// even then never a metadata address or one of this host's own.
func allowAddr(p *policy.Policy, a netip.Addr, port int) bool {
	a = a.Unmap()
	if a.Zone() != "" || !a.IsValid() {
		return false
	}
	blocked := netrules.AddrDenied(a)
	for _, e := range p.Network.Egress {
		if e.CIDR == "" || !hasPort(e.Ports, port) {
			continue
		}
		pfx, err := netip.ParsePrefix(e.CIDR)
		if err != nil || !pfx.Contains(a) {
			continue
		}
		if !blocked || (e.Internal && netrules.Exceptable(a)) {
			return true
		}
	}
	return false
}

// allowHostForward: the callee's listen rule must name the host as a peer.
func allowHostForward(callee *policy.Policy, port int) bool {
	for _, l := range callee.Network.Listen {
		if l.Port != port {
			continue
		}
		for _, f := range l.From {
			if f == policy.PeerHost {
				return true
			}
		}
	}
	return false
}

// allowRoute reports whether caller may reach callee's port. Both sides
// must agree: the caller lists a route, and the callee listens for it.
func allowRoute(caller, callee *policy.Policy, port int) bool {
	out := false
	for _, r := range caller.Network.Routes {
		if r.To == callee.Name && r.Port == port {
			out = true
			break
		}
	}
	if !out {
		return false
	}
	for _, l := range callee.Network.Listen {
		if l.Port != port {
			continue
		}
		for _, f := range l.From {
			if f == caller.Name {
				return true
			}
		}
	}
	return false
}

// allowRemote reports whether the caller's policy lists a route to port of
// workload vm on the paired host peer. The other host decides separately
// (allowRemoteIn); both must agree.
func allowRemote(caller *policy.Policy, peer, vm string, port int) bool {
	for _, r := range caller.Network.Remote {
		if r.Peer == peer && r.VM == vm && r.Port == port {
			return true
		}
	}
	return false
}

// allowRemoteIn reports whether callee listens on port for workload from on
// the paired host peer (a listen "from" entry "PEER/NAME").
func allowRemoteIn(callee *policy.Policy, peer, from string, port int) bool {
	want := policy.RemoteFrom(peer, from)
	for _, l := range callee.Network.Listen {
		if l.Port != port {
			continue
		}
		for _, f := range l.From {
			if f == want {
				return true
			}
		}
	}
	return false
}

// secretsFor returns the indexes of the secret rules (of the policy the VM
// started with; they never change while it runs) that may be sent to host.
func secretsFor(p *policy.Policy, host string) []int {
	var idx []int
	for i, s := range p.Network.Secrets {
		for _, h := range s.Hosts {
			if strings.HasSuffix(h, policy.VMDomain) && h != policy.HostDomain {
				break // swapped by the guest's own agent, not here
			}
			if hostMatches(h, host) {
				idx = append(idx, i)
				break
			}
		}
	}
	return idx
}
