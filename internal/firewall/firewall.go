// Package firewall renders the host nftables ruleset that backs up the
// router's own checks.
//
// Two kinds of host process matter:
//
//   - VM processes (QEMU), which run as per-VM uids. A guest has no NIC and
//     reaches the outside only through vsock and the router, so these uids
//     get no IP traffic at all.
//   - The router (the scuro daemon's uid). It may open TCP connections to
//     public addresses and ask the host's resolvers for DNS. Everything the
//     router refuses in code (netrules) is refused here as well, so a router
//     bug cannot reach this host's services, the LAN or cloud metadata.
//
// Other users' traffic is not touched. Unix sockets and vsock are not IP
// and are not affected.
package firewall

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"

	"scuro/internal/netrules"
)

// Table is the nftables table Scuro owns. Nothing else should write to it.
const Table = "scuro"

// Config describes this host.
type Config struct {
	RouterUID  int          // uid the scuro daemon runs as
	VMUIDFirst int          // first per-VM uid
	VMUIDLast  int          // last per-VM uid
	DNS        []netip.Addr // resolvers the router may query on port 53
	// HostNets are this host's own networks (see netrules.HostNetworks);
	// they are refused as well, even when they are public ranges.
	HostNets []netip.Prefix
	// Allow opens private ranges for workloads whose policy has an
	// "internal" egress rule. Each must pass netrules.PrefixInternal. The
	// host's own addresses stay refused.
	Allow []netip.Prefix
	// HostPorts opens TCP ports on this host's own addresses (loopback
	// included) to the router, for policies with a host_services entry. The
	// rest of the host stays refused.
	HostPorts []int
	// Peers are the exact address and TCP port of each paired host the daemon
	// dials (docs/peers.md): the router uid may reach these and nothing else
	// in their private range. Each address must pass netrules.Exceptable.
	Peers []Endpoint
}

// Endpoint is one address and TCP port.
type Endpoint struct {
	Addr netip.Addr
	Port int
}

func (c Config) validate() error {
	var errs []error
	if c.RouterUID <= 0 {
		errs = append(errs, errors.New("router uid must be a non-root uid"))
	}
	if c.VMUIDFirst <= 0 || c.VMUIDLast < c.VMUIDFirst {
		errs = append(errs, fmt.Errorf("bad VM uid range %d-%d", c.VMUIDFirst, c.VMUIDLast))
	}
	if c.RouterUID >= c.VMUIDFirst && c.RouterUID <= c.VMUIDLast {
		errs = append(errs, errors.New("router uid is inside the VM uid range"))
	}
	if len(c.DNS) == 0 {
		errs = append(errs, errors.New("no DNS resolvers: the router could not resolve names"))
	}
	for _, a := range c.DNS {
		if !a.IsValid() || a.Zone() != "" {
			errs = append(errs, fmt.Errorf("bad resolver address %v", a))
		}
	}
	for _, p := range c.Allow {
		if !netrules.PrefixInternal(p) || p != p.Masked() {
			errs = append(errs, fmt.Errorf("cannot allow %v: only a range inside the private ranges, without metadata addresses, can be opened", p))
		}
	}
	for _, e := range c.Peers {
		if !netrules.Exceptable(e.Addr) || e.Addr.Zone() != "" {
			errs = append(errs, fmt.Errorf("peer address %v cannot be opened", e.Addr))
		}
		if e.Port < 1 || e.Port > 65535 {
			errs = append(errs, fmt.Errorf("peer port %d is outside 1-65535", e.Port))
		} else if why, bad := netrules.DeniedPorts[e.Port]; bad {
			errs = append(errs, fmt.Errorf("peer port %d is never allowed: %s", e.Port, why))
		}
	}
	seen := map[int]bool{}
	for _, p := range c.HostPorts {
		if p < 1 || p > 65535 {
			errs = append(errs, fmt.Errorf("host port %d is outside 1-65535", p))
		} else if why, bad := netrules.DeniedPorts[p]; bad {
			errs = append(errs, fmt.Errorf("host port %d is never allowed: %s", p, why))
		} else if seen[p] {
			errs = append(errs, fmt.Errorf("host port %d is listed twice", p))
		}
		seen[p] = true
	}
	return errors.Join(errs...)
}

// Render returns the ruleset as an nft script. Loading it with `nft -f`
// replaces the whole table in one transaction.
func Render(c Config) (string, error) {
	if err := c.validate(); err != nil {
		return "", fmt.Errorf("firewall: %w", err)
	}
	var d4, d6, dns4, dns6, a4, a6, pe4, pe6 []string
	peers := make([]Endpoint, len(c.Peers))
	for i, e := range c.Peers {
		// ::ffff:10.0.0.5 and 10.0.0.5 are one address, and nft refuses a
		// set that lists an element twice.
		peers[i] = Endpoint{Addr: e.Addr.Unmap(), Port: e.Port}
	}
	sort.Slice(peers, func(i, j int) bool {
		if peers[i].Addr != peers[j].Addr {
			return peers[i].Addr.Less(peers[j].Addr)
		}
		return peers[i].Port < peers[j].Port
	})
	for i, e := range peers {
		if i > 0 && peers[i-1] == e {
			continue
		}
		el := fmt.Sprintf("%s . %d", e.Addr, e.Port)
		if e.Addr.Is4() {
			pe4 = append(pe4, el)
		} else {
			pe6 = append(pe6, el)
		}
	}
	denied := netrules.Denied()
	for _, p := range c.HostNets {
		if p.IsValid() && !p.Addr().Is4In6() {
			denied = append(denied, p.Masked())
		}
	}
	for _, p := range c.Allow {
		if p.Addr().Is4() {
			a4 = append(a4, p.String())
		} else {
			a6 = append(a6, p.String())
		}
	}
	for _, p := range denied {
		if p.Addr().Is4() {
			d4 = append(d4, p.String())
		} else if !p.Addr().Is4In6() {
			// v4-mapped addresses never appear on the wire; the IPv4 set
			// covers what they would carry.
			d6 = append(d6, p.String())
		}
	}
	for _, a := range c.DNS {
		a = a.Unmap()
		if a.Is4() {
			dns4 = append(dns4, a.String())
		} else {
			dns6 = append(dns6, a.String())
		}
	}
	sort.Strings(dns4)
	sort.Strings(dns6)
	sort.Strings(a4)
	sort.Strings(a6)
	ports := make([]int, 0, len(netrules.DeniedPorts))
	for p := range netrules.DeniedPorts {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	portList := make([]string, len(ports))
	for i, p := range ports {
		portList[i] = fmt.Sprint(p)
	}

	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("# Generated by Scuro from the host firewall settings. Do not edit. Change them with `scuro firewall`.")
	w("# Creating then deleting the table makes this file replace it atomically.")
	w("table inet %s", Table)
	w("delete table inet %s", Table)
	w("")
	w("table inet %s {", Table)
	set := func(name, typ string, elems []string) {
		w("\tset %s {", name)
		w("\t\ttype %s", typ)
		w("\t\tflags interval")
		w("\t\tauto-merge") // tolerate overlapping ranges in netrules
		if len(elems) > 0 {
			w("\t\telements = { %s }", strings.Join(elems, ", "))
		}
		w("\t}")
	}
	set("denied4", "ipv4_addr", d4)
	set("denied6", "ipv6_addr", d6)
	set("allow4", "ipv4_addr", a4)
	set("allow6", "ipv6_addr", a6)
	pairSet := func(name, typ string, elems []string) {
		w("\tset %s {", name)
		w("\t\ttype %s . inet_service", typ)
		if len(elems) > 0 {
			w("\t\telements = { %s }", strings.Join(elems, ", "))
		}
		w("\t}")
	}
	pairSet("peers4", "ipv4_addr", pe4)
	pairSet("peers6", "ipv6_addr", pe6)
	set("dns4", "ipv4_addr", dns4)
	set("dns6", "ipv6_addr", dns6)
	w("")
	// Only the router's own packets enter the router chain. Never select
	// "everyone but the router" with skuid !=: packets the kernel sends on
	// its own (IPv6 neighbour discovery, for one) have no socket owner, so
	// they match neither == nor !=, and would fall into the router rules.
	w("\tchain output {")
	w("\t\ttype filter hook output priority filter; policy accept;")
	w("")
	w("\t\t# VM processes: no IP traffic at all.")
	w("\t\tmeta skuid %d-%d counter reject comment \"scuro: VM uid\"", c.VMUIDFirst, c.VMUIDLast)
	w("\t\tmeta skuid %d jump router", c.RouterUID)
	w("\t}")
	w("")
	w("\tchain router {")
	w("\t\tip daddr @dns4 meta l4proto { tcp, udp } th dport 53 accept")
	w("\t\tip6 daddr @dns6 meta l4proto { tcp, udp } th dport 53 accept")
	w("\t\tmeta l4proto != tcp counter reject comment \"scuro: router is TCP only\"")
	w("\t\t# Only TCP from here on; a reset makes refused dials fail at once.")
	w("\t\ttcp dport { %s } counter reject with tcp reset comment \"scuro: denied port\"", strings.Join(portList, ", "))
	if len(c.HostPorts) > 0 {
		hp := append([]int(nil), c.HostPorts...)
		sort.Ints(hp)
		hs := make([]string, len(hp))
		for i, p := range hp {
			hs[i] = fmt.Sprint(p)
		}
		w("\t\t# Ports of services on this host that a policy's host_services may open.")
		w("\t\tfib daddr type local tcp dport { %s } accept", strings.Join(hs, ", "))
	}
	w("\t\t# This host's own addresses are never reachable, even inside an opened range.")
	w("\t\tfib daddr type local counter reject with tcp reset comment \"scuro: this host\"")
	w("\t\t# The one address and port of each paired host (scuro peer): see docs/peers.md.")
	w("\t\tip daddr . tcp dport @peers4 accept")
	w("\t\tip6 daddr . tcp dport @peers6 accept")
	w("\t\t# Private ranges that a policy's \"internal\" rule may open on this host.")
	w("\t\tip daddr @allow4 accept")
	w("\t\tip6 daddr @allow6 accept")
	w("\t\tip daddr @denied4 counter reject with tcp reset comment \"scuro: denied range\"")
	w("\t\tip6 daddr @denied6 counter reject with tcp reset comment \"scuro: denied range\"")
	w("\t\taccept")
	w("\t}")
	w("}")
	return b.String(), nil
}

// ParseResolvConf returns the nameserver addresses in a resolv.conf.
func ParseResolvConf(r io.Reader) ([]netip.Addr, error) {
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i] // a comment, also behind an address
		}
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		a, err := netip.ParseAddr(f[1])
		if err != nil {
			return nil, fmt.Errorf("resolv.conf: bad nameserver %q", f[1])
		}
		if a.Zone() != "" {
			continue // link-local with a zone; the Go resolver skips these too
		}
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out, sc.Err()
}
