// Package netrules holds the address ranges no workload may reach,
// whatever its policy says. Policy validation uses it to reject CIDR
// rules, and the router uses it on every address it resolves or is asked
// to connect to, so a DNS name that points at a private address is still
// refused.
package netrules

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

// denied are never reachable from a guest: this host and its networks,
// cloud metadata, special-purpose and documentation ranges, and IPv6
// transition prefixes that embed IPv4 addresses and could tunnel to any of
// the above.
var denied = mustPrefixes(
	// IPv4
	"0.0.0.0/8",        // "this network"
	"10.0.0.0/8",       // private
	"100.64.0.0/10",    // carrier-grade NAT
	"127.0.0.0/8",      // loopback
	"168.63.129.16/32", // Azure WireServer / host agent; a public address
	"169.254.0.0/16",   // link-local, includes 169.254.169.254 metadata
	"172.16.0.0/12",    // private
	"192.0.0.0/24",     // IETF protocol assignments
	"192.0.2.0/24",     // documentation
	"192.88.99.0/24",   // 6to4 relay anycast
	"192.168.0.0/16",   // private
	"198.18.0.0/15",    // benchmarking
	"198.51.100.0/24",  // documentation
	"203.0.113.0/24",   // documentation
	"224.0.0.0/4",      // multicast
	"240.0.0.0/4",      // reserved, includes broadcast
	// IPv6
	"::/96",           // unspecified, loopback and IPv4-compatible (embeds IPv4)
	"::ffff:0:0/96",   // IPv4-mapped (callers unmap first; listed for CIDR rules)
	"::ffff:0:0:0/96", // IPv4-translated, embeds IPv4
	"64:ff9b::/96",    // NAT64, embeds IPv4
	"64:ff9b:1::/48",  // local-use NAT64
	"100::/64",        // discard
	"2001::/32",       // Teredo, embeds IPv4
	"2001:db8::/32",   // documentation
	"2002::/16",       // 6to4, embeds IPv4
	"fc00::/7",        // unique local, includes fd00:ec2::254 metadata
	"fe80::/10",       // link-local
	"fec0::/10",       // deprecated site-local
	"ff00::/8",        // multicast
)

// DeniedPorts are refused for every destination. DNS belongs to the router,
// and DNS-over-TLS would let a guest bypass it.
var DeniedPorts = map[int]string{
	53:  "DNS is answered by the router",
	853: "DNS-over-TLS bypasses router DNS",
}

// Denied returns a copy of the denied ranges, for code that has to express
// them elsewhere (the host firewall).
func Denied() []netip.Prefix {
	return append([]netip.Prefix(nil), denied...)
}

// AddrDenied reports whether a single address is off limits. IPv4-mapped
// IPv6 addresses are checked as the IPv4 address they carry. Zoned
// addresses are always denied.
func AddrDenied(a netip.Addr) bool {
	if !a.IsValid() || a.Zone() != "" {
		return true
	}
	a = a.Unmap()
	for _, p := range denied {
		if p.Contains(a) {
			return true
		}
	}
	return inHostNets(a)
}

// PrefixDenied reports whether any address in p is off limits.
func PrefixDenied(p netip.Prefix) bool {
	if !p.IsValid() {
		return true
	}
	for _, d := range denied {
		if d.Overlaps(p) {
			return true
		}
	}
	// A v4-mapped v6 prefix is the v4 prefix in disguise.
	if p.Addr().Is4In6() {
		return true
	}
	return false
}

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// internal are the private ranges inside denied that an egress cidr rule can
// open with "internal": true (a service on the LAN, say). Everything else in
// denied, and this host's own addresses, stay closed whatever the policy says.
var internal = mustPrefixes(
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"100.64.0.0/10", // carrier-grade NAT; Alibaba metadata 100.100.100.200 is carved out below
	"fc00::/7",
)

// metadata addresses inside the internal ranges, closed even when the range
// around them is opened.
var metadata = mustPrefixes(
	"100.100.100.200/32", // Alibaba Cloud
	"fd00:ec2::254/128",  // AWS IPv6
	"fd20:ce::254/128",   // Google Cloud IPv6 (reserved)
)

// PrefixInternal reports whether p lies inside the private ranges and holds
// no metadata address, so an "internal" rule may open it.
func PrefixInternal(p netip.Prefix) bool {
	if !p.IsValid() || p.Addr().Is4In6() {
		return false
	}
	ok := false
	for _, r := range internal {
		if r.Bits() <= p.Bits() && r.Contains(p.Addr()) {
			ok = true
		}
	}
	if !ok {
		return false
	}
	for _, m := range metadata {
		if m.Overlaps(p) {
			return false
		}
	}
	return true
}

// Exceptable reports whether an "internal" rule may open the single address
// a: it is in a private range and is neither a metadata address nor one of
// this host's own addresses.
func Exceptable(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.Zone() != "" {
		return false
	}
	// Unknown is not "none of this host's own": without the list nothing opens.
	if own, known := hostAddr(a); own || !known {
		return false
	}
	return PrefixInternal(netip.PrefixFrom(a, a.BitLen()))
}

// The host's networks and addresses change (DHCP, VPNs, new bridges), so
// they are read from the interfaces and cached briefly. Every lookup reads and
// checks one snapshot under hostMu, so a refresh by another goroutine cannot
// come between the two.
var (
	hostMu     sync.Mutex
	hostAt     time.Time
	hostErr    error // a failed refresh blocks routing until a successful retry
	hostNets   []netip.Prefix
	hostAddrs  map[netip.Addr]bool
	hostSource = net.InterfaceAddrs // replaced in tests
	hostTTL    = 30 * time.Second
	// hostRetry is how long a failed read stands. No VM reaches an outside
	// address meanwhile, so it is short.
	hostRetry = time.Second
)

// loadHostLocked refreshes the snapshot when it is due and reports whether it
// can be used. The caller holds hostMu.
func loadHostLocked() bool {
	ttl := hostTTL
	if hostErr != nil {
		ttl = hostRetry
	}
	if !hostAt.IsZero() && time.Since(hostAt) < ttl {
		return hostErr == nil
	}
	as, err := hostSource()
	hostAt, hostErr = time.Now(), err
	if err != nil {
		// Keep the last good snapshot for diagnostics/firewall generation,
		// but do not authorize dials using stale or missing local state.
		return false
	}
	nets, addrs := []netip.Prefix(nil), map[netip.Addr]bool{}
	for _, a := range as {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipn.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		addrs[ip] = true
		ones, bits := ipn.Mask.Size()
		if ip.Is4() && bits == 128 {
			ones, bits = ones-96, 32
		}
		// Size answers 0, 0 for a mask that is no prefix. Read as a /0 it
		// would close every outside address, so only the address counts.
		if bits != ip.BitLen() || ones < 0 {
			ones = ip.BitLen()
		}
		nets = append(nets, netip.PrefixFrom(ip, ones).Masked())
	}
	hostNets, hostAddrs = nets, addrs
	return true
}

// IsLocal reports whether a is a loopback address or one of this host's own
// addresses: the only places a policy's host_services entry may point.
func IsLocal(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.Zone() != "" {
		return false
	}
	if a.IsLoopback() {
		return true
	}
	// Unknown addresses must not become host-service targets.
	own, known := hostAddr(a)
	return own && known
}

// hostAddr reports whether a is one of this host's own addresses, and whether
// the addresses are known at all.
func hostAddr(a netip.Addr) (own, known bool) {
	hostMu.Lock()
	defer hostMu.Unlock()
	if !loadHostLocked() {
		return false, false
	}
	return hostAddrs[a], true
}

// HostNetworks returns the networks this host is directly connected to
// (the subnet of every interface address). Private ones are already in the
// denied list; this adds public subnets, such as a LAN that uses a public
// range or the IPv6 prefix the host got from its router.
func HostNetworks() []netip.Prefix {
	hostMu.Lock()
	defer hostMu.Unlock()
	loadHostLocked()
	return append([]netip.Prefix(nil), hostNets...)
}

func inHostNets(a netip.Addr) bool {
	hostMu.Lock()
	defer hostMu.Unlock()
	if !loadHostLocked() {
		return true // unknown local networks cannot authorize outside traffic
	}
	for _, p := range hostNets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
