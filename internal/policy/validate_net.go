package policy

import (
	"fmt"
	"net/netip"
	"strings"

	"scuro/internal/credential"
	"scuro/internal/netrules"
)

func validPort(p int) bool { return p >= 1 && p <= 65535 }

func checkPorts(ports []int) error {
	if len(ports) == 0 || len(ports) > MaxPortsPerRule {
		return fmt.Errorf("needs 1-%d ports", MaxPortsPerRule)
	}
	seen := map[int]bool{}
	for _, p := range ports {
		if !validPort(p) {
			return fmt.Errorf("%d is outside 1-65535", p)
		}
		if why, bad := netrules.DeniedPorts[p]; bad {
			return fmt.Errorf("port %d is never allowed: %s", p, why)
		}
		if seen[p] {
			return fmt.Errorf("%d is listed twice", p)
		}
		seen[p] = true
	}
	return nil
}

// checkHost accepts a lowercase DNS name with at least two labels, or
// "*.name" where name has at least two labels (so "*.com" is refused).
func checkHost(h string) error {
	name := h
	wildcard := false
	if rest, ok := strings.CutPrefix(h, "*."); ok {
		name, wildcard = rest, true
	}
	if len(name) > 253 {
		return fmt.Errorf("%q is longer than 253 characters", h)
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return fmt.Errorf("%q is an IP address. Use cidr with a /32 or /128", h)
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		if wildcard {
			return fmt.Errorf("%q is too broad. A wildcard needs at least two labels after \"*.\"", h)
		}
		return fmt.Errorf("%q needs at least two labels", h)
	}
	for _, l := range labels {
		if !validHostLabel(l) {
			return fmt.Errorf("%q has invalid label %q (lowercase a-z, 0-9, '-' only. Wildcards only as a leading \"*.\")", h, l)
		}
	}
	// Reject all-numeric top label, which is how inet_aton-style IPv4
	// spellings ("127.1", "0x7f.1") would sneak through.
	if allDigits(labels[len(labels)-1]) {
		return fmt.Errorf("%q has a numeric top-level label", h)
	}
	for _, s := range localSuffixes {
		if name == s || strings.HasSuffix(name, "."+s) {
			return fmt.Errorf("%q is a local name. Local destinations are never allowed", h)
		}
	}
	return nil
}

func validHostLabel(l string) bool {
	if len(l) < 1 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

// parseMaskedPrefix parses a cidr and rejects one with host bits set.
func parseMaskedPrefix(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return p, fmt.Errorf("%q: %v", s, err)
	}
	if p != p.Masked() {
		return p, fmt.Errorf("%q has host bits set. Did you mean %s?", s, p.Masked())
	}
	return p, nil
}

func checkCIDR(s string) error {
	p, err := parseMaskedPrefix(s)
	if err != nil {
		return err
	}
	if netrules.PrefixDenied(p) {
		return fmt.Errorf("%q overlaps a range that is never allowed (private, loopback, link-local, metadata, multicast, reserved or IPv4-embedding IPv6). To reach a private LAN range, use \"internal\": true", s)
	}
	return nil
}

// checkInternalCIDR accepts a cidr inside the private ranges that holds no
// cloud metadata address.
func checkInternalCIDR(s string) error {
	p, err := parseMaskedPrefix(s)
	if err != nil {
		return err
	}
	if !netrules.PrefixInternal(p) {
		return fmt.Errorf("%q is not inside a private range (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7) or holds a metadata address. Loopback, link-local and the rest are never allowed", s)
	}
	return nil
}

func validateSecrets(n *Network, add func(string, ...any)) {
	if len(n.Secrets) > MaxSecretRules {
		add("network.secrets: %d entries, limit is %d", len(n.Secrets), MaxSecretRules)
	}
	envs := map[string]bool{}
	for i, s := range n.Secrets {
		where := fmt.Sprintf("network.secrets[%d]", i)
		if s.Type != "" && !s.Type.HeaderCompatible() && s.Type != credential.UsernamePassword {
			add("%s.type: unsupported credential type", where)
		}
		if s.Type == credential.UsernamePassword {
			if s.Verify || !strings.EqualFold(s.Header, "Authorization") || s.Format != "Basic {secret}" {
				add("%s: a Login requires header Authorization and format Basic {secret}; verify is not supported", where)
			}
			for _, host := range s.Hosts {
				if strings.HasSuffix(host, VMDomain) {
					add("%s: HTTP Basic is supported only for HTTPS destinations outside the guest; VM and host.scuro destinations are not supported", where)
				}
			}
		}
		if !validName(s.Name) {
			add("%s.name: %q must be 1-63 chars of a-z, 0-9 and '-', starting with a letter", where, s.Name)
		}
		switch {
		case !validEnvName(s.Env):
			add("%s.env: %q is not an environment variable name (A-Z, a-z, 0-9, '_', not starting with a digit)", where, s.Env)
		case reservedEnv[s.Env] || strings.HasPrefix(s.Env, "LD_") || strings.HasSuffix(strings.ToUpper(s.Env), "_PROXY"):
			add("%s.env: %q is used by the system and cannot hold a secret", where, s.Env)
		case envs[s.Env]:
			add("%s.env: %q is used twice", where, s.Env)
		}
		envs[s.Env] = true
		if s.Verify {
			if len(s.Hosts) > 0 || s.Header != "" || s.Format != "" {
				add("%s: verify holds the real value for this VM to check, so hosts, header and format must be left out", where)
			}
			continue
		}
		if len(s.Hosts) < 1 || len(s.Hosts) > MaxPortsPerRule {
			add("%s.hosts: needs 1-%d hosts", where, MaxPortsPerRule)
		}
		vmHosts := 0
		for j, h := range s.Hosts {
			if h == HostDomain {
				// Swapped by the router, like an internet host.
				if len(n.HostServices) == 0 {
					add("%s.hosts[%d]: no network.host_services entry, so the secret could never be used", where, j)
				}
				continue
			}
			if vm, ok := strings.CutSuffix(h, VMDomain); ok {
				vmHosts++
				if !validName(vm) {
					add("%s.hosts[%d]: %q is not NAME.scuro with a valid VM name", where, j, h)
				} else if !hasRouteTo(n, vm) {
					add("%s.hosts[%d]: no network.routes entry to %s, so the secret could never be used", where, j, vm)
				}
				continue
			}
			if err := checkHost(h); err != nil {
				add("%s.hosts[%d]: %v", where, j, err)
			}
		}
		if vmHosts > 0 && vmHosts != len(s.Hosts) {
			add("%s.hosts: either all NAME.scuro (VMs) or all internet hosts, not both", where)
		}
		if !validHeaderName(s.Header) || forbiddenHeaders[strings.ToLower(s.Header)] || strings.HasPrefix(strings.ToLower(s.Header), "proxy-") {
			add("%s.header: %q is not a header a secret may use (for example Authorization or X-Api-Key)", where, s.Header)
		}
		if s.Format != "" {
			if len(s.Format) > 256 || strings.Count(s.Format, "{secret}") != 1 || strings.ContainsFunc(s.Format, func(r rune) bool { return r < ' ' || r > '~' }) {
				add("%s.format: must be at most 256 plain ASCII characters, one line, and contain {secret} exactly once, like \"Bearer {secret}\"", where)
			}
		}
	}
}

func validateLocalPorts(n *Network, self string, add func(string, ...any)) {
	if len(n.LocalPorts) > MaxRoutes {
		add("network.local_ports: %d entries, limit is %d", len(n.LocalPorts), MaxRoutes)
	}
	seen := map[int]bool{}
	for i, lp := range n.LocalPorts {
		where := fmt.Sprintf("network.local_ports[%d]", i)
		switch {
		case !validPort(lp.Local):
			add("%s.local: %d is outside 1-65535", where, lp.Local)
		case guestProxyPorts[lp.Local]:
			add("%s.local: %d is used by the guest's proxy", where, lp.Local)
		case seen[lp.Local]:
			add("%s.local: %d is listed twice", where, lp.Local)
		}
		seen[lp.Local] = true
		if !validPort(lp.Port) {
			add("%s.port: %d is outside 1-65535", where, lp.Port)
			continue
		}
		switch {
		case lp.To == PeerHost:
			found := false
			for _, h := range n.HostServices {
				found = found || h.Port == lp.Port
			}
			if !found {
				add("%s: no network.host_services entry for port %d, so it could never connect", where, lp.Port)
			}
		case !validName(lp.To):
			add("%s.to: %q is not \"host\" or a workload name", where, lp.To)
		case lp.To == self:
			add("%s.to: a workload cannot reach itself", where)
		default:
			found := false
			for _, rt := range n.Routes {
				found = found || (rt.To == lp.To && rt.Port == lp.Port)
			}
			if !found {
				add("%s: no network.routes entry to %s port %d, so it could never connect", where, lp.To, lp.Port)
			}
		}
	}
}

func validateHostServices(n *Network, add func(string, ...any)) {
	if len(n.HostServices) > MaxHostServices {
		add("network.host_services: %d entries, limit is %d", len(n.HostServices), MaxHostServices)
	}
	seen := map[int]bool{}
	for i, h := range n.HostServices {
		where := fmt.Sprintf("network.host_services[%d]", i)
		if !validPort(h.Port) {
			add("%s.port: %d is outside 1-65535", where, h.Port)
		} else if why, bad := netrules.DeniedPorts[h.Port]; bad {
			add("%s.port: port %d is never allowed: %s", where, h.Port, why)
		}
		if seen[h.Port] {
			add("%s.port: %d is listed twice", where, h.Port)
		}
		seen[h.Port] = true
		if h.Address == "" {
			continue
		}
		a, err := netip.ParseAddr(h.Address)
		switch {
		case err != nil || a.Zone() != "" || a.Is4In6():
			add("%s.address: %q is not an IP address of this machine (like 127.0.0.1 or 192.168.1.20)", where, h.Address)
		case a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast():
			add("%s.address: %q cannot be connected to; name the address the service listens on", where, h.Address)
		}
	}
}

func hasRouteTo(n *Network, vm string) bool {
	for _, rt := range n.Routes {
		if rt.To == vm {
			return true
		}
	}
	return false
}

func validEnvName(s string) bool {
	if s == "" || len(s) > 64 || s[0] >= '0' && s[0] <= '9' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

func validHeaderName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}
