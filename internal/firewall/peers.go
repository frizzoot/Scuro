package firewall

import (
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"scuro/internal/netrules"
	"scuro/internal/peer"
)

// PeerEndpoints reads the paired hosts in dir (peers.json) and returns the
// address and port the daemon dials for each: the ssh port of an ssh:// peer,
// or the port of a HOST:PORT peer. Only private addresses given as literals
// are returned; a host name cannot be written into the ruleset, and a public
// address is already reachable. A missing or unreadable list gives none.
func PeerEndpoints(dir string) []Endpoint {
	st, err := peer.LoadStore(dir)
	if err != nil {
		return nil
	}
	seen := map[Endpoint]bool{}
	var out []Endpoint
	for _, p := range st.Peers {
		host, port := "", 0
		if strings.HasPrefix(p.Address, peer.SSHScheme) {
			t, err := peer.ParseSSH(p.Address)
			if err != nil {
				continue
			}
			host, port = t.Host, 22
			if t.Port != "" {
				port, _ = strconv.Atoi(t.Port)
			}
		} else if h, ps, err := net.SplitHostPort(p.Address); err == nil {
			host = h
			port, _ = strconv.Atoi(ps)
		}
		a, err := netip.ParseAddr(host)
		if err != nil || a.Zone() != "" || port < 1 || port > 65535 {
			continue
		}
		a = a.Unmap()
		if _, bad := netrules.DeniedPorts[port]; bad || !netrules.Exceptable(a) {
			continue // the ruleset refuses these ports for every address
		}
		e := Endpoint{Addr: a, Port: port}
		if !seen[e] {
			seen[e] = true
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Addr != out[j].Addr {
			return out[i].Addr.Less(out[j].Addr)
		}
		return out[i].Port < out[j].Port
	})
	return out
}
