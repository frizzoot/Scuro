package app

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"scuro/internal/policy"
)

func parsePorts(s string) ([]int, error) {
	var out []int
	for _, f := range strings.Split(s, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil {
			return nil, fmt.Errorf("%q is not a port number", f)
		}
		out = append(out, n)
	}
	return out, nil
}

func ParseEgress(s string) (policy.EgressRule, error) {
	i := strings.LastIndex(s, ":")
	if i < 1 {
		return policy.EgressRule{}, fmt.Errorf("%q: write it as HOST:PORT, e.g. api.example.com:443", s)
	}
	ports, err := parsePorts(s[i+1:])
	if err != nil {
		return policy.EgressRule{}, fmt.Errorf("%q: %v", s, err)
	}
	r := policy.EgressRule{Ports: ports}
	if strings.Contains(s[:i], "/") {
		r.CIDR = s[:i]
	} else {
		r.Host = s[:i]
	}
	return r, nil
}

func MarshalPolicy(p *policy.Policy) ([]byte, error) {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// HostSSH reports whether a listen rule lets this host reach sshd in the VM.
// A port 22 rule open only to other VMs does not.
func HostSSH(l policy.Listen) bool {
	return l.Port == 22 && slices.Contains(l.From, "host")
}

// CoversSource reports whether a policy reaches an image's install source
// host over HTTPS. A rule for the host on another port does not count.
func CoversSource(p *policy.Policy, host string) bool {
	return slices.ContainsFunc(p.Network.Egress, func(e policy.EgressRule) bool {
		return (e.Host == host || e.Host == policy.AnyHost) && slices.Contains(e.Ports, 443)
	})
}

// AddSource gives a policy read-only HTTPS access to an install source.
func AddSource(p *policy.Policy, host string) {
	p.Network.Egress = append(p.Network.Egress, policy.EgressRule{Host: host, Ports: []int{443}, Access: policy.AccessReadOnly})
}

// AddHostLogin opens port 22 to this host, on the existing port 22 rule
// when there is one, so the policy keeps a single rule per port.
func AddHostLogin(p *policy.Policy) {
	if i := slices.IndexFunc(p.Network.Listen, func(l policy.Listen) bool { return l.Port == 22 }); i >= 0 {
		if !slices.Contains(p.Network.Listen[i].From, "host") {
			p.Network.Listen[i].From = append(p.Network.Listen[i].From, "host")
		}
		return
	}
	p.Network.Listen = append(p.Network.Listen, policy.Listen{Port: 22, From: []string{"host"}})
}
