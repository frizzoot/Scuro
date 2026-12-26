package firewall

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"sort"

	"scuro/internal/strictjson"
)

// Where install.sh and `scuro firewall allow-...` keep the host's firewall
// choices and the ruleset made from them.
const (
	SettingsPath = "/etc/scuro/firewall.json"
	RulesPath    = "/etc/scuro/firewall.nft"
)

// Settings are the choices behind the ruleset that are not read from the host
// itself (its resolvers and networks are read again each time). They are saved
// beside the ruleset so a reinstall or a later `scuro firewall allow-...` keeps
// them.
type Settings struct {
	RouterUID  int      `json:"router_uid"`
	VMUIDFirst int      `json:"vm_uid_first"`
	VMUIDLast  int      `json:"vm_uid_last"`
	Internal   []string `json:"allow_internal,omitempty"` // private ranges, as CIDR
	HostPorts  []int    `json:"host_ports,omitempty"`     // ports on this host
}

// LoadSettings reads a settings file. Unknown fields are an error.
func LoadSettings(path string) (*Settings, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return nil, err
	}
	var s Settings
	if err := strictjson.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if _, err := s.Config(nil, nil); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	s.normalize()
	return &s, nil
}

// JSON returns the file contents.
func (s Settings) JSON() []byte {
	s.normalize()
	b, _ := json.MarshalIndent(s, "", "  ")
	return append(b, '\n')
}

// normalize sorts and drops duplicates so the file is stable.
func (s *Settings) normalize() {
	ports := map[int]bool{}
	for _, p := range s.HostPorts {
		ports[p] = true
	}
	s.HostPorts = s.HostPorts[:0:0]
	for p := range ports {
		s.HostPorts = append(s.HostPorts, p)
	}
	sort.Ints(s.HostPorts)
	ranges := map[string]bool{}
	for _, r := range s.Internal {
		if p, err := netip.ParsePrefix(r); err == nil {
			ranges[p.Masked().String()] = true
		} else {
			ranges[r] = true
		}
	}
	s.Internal = s.Internal[:0:0]
	for r := range ranges {
		s.Internal = append(s.Internal, r)
	}
	sort.Strings(s.Internal)
}

// Config turns the settings plus what was read from the host into a Config,
// and reports anything Render would refuse.
func (s Settings) Config(dns []netip.Addr, hostNets []netip.Prefix) (Config, error) {
	c := Config{RouterUID: s.RouterUID, VMUIDFirst: s.VMUIDFirst, VMUIDLast: s.VMUIDLast,
		DNS: dns, HostNets: hostNets, HostPorts: s.HostPorts}
	var errs []error
	for _, r := range s.Internal {
		p, err := netip.ParsePrefix(r)
		if err != nil {
			errs = append(errs, fmt.Errorf("%q is not a range like 10.1.2.0/24", r))
			continue
		}
		c.Allow = append(c.Allow, p)
	}
	probe := c
	if len(probe.DNS) == 0 {
		probe.DNS = []netip.Addr{netip.MustParseAddr("127.0.0.53")}
	}
	if err := probe.validate(); err != nil {
		errs = append(errs, err)
	}
	return c, errors.Join(errs...)
}
