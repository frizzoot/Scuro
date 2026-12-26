package app

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"scuro/internal/policy"
	"scuro/internal/term"
)

func portList(ports []int) string {
	var s []string
	for _, p := range ports {
		s = append(s, strconv.Itoa(p))
	}
	if len(s) == 1 {
		return "port " + s[0]
	}
	return "ports " + strings.Join(s, ", ")
}

// PolicyRow is one labelled fact of a policy description. A row with more
// than one line lists one rule on each line.
type PolicyRow struct {
	Label string
	Lines []string
}

// shortDigest shortens "sha256:<64 hex>" for a one-line row. The policy file
// holds the full value.
func shortDigest(d string) string {
	if h, ok := strings.CutPrefix(d, "sha256:"); ok && len(h) > 16 {
		return "sha256:" + h[:16] + "..."
	}
	return d
}

// PolicyRows describes what policy p allows, row by row, in the order and
// words of `scuro policy show`. The dashboard draws the same rows and wraps
// the long ones. Access level and ports come before a destination, so a
// narrow view that cuts a long name keeps them.
func PolicyRows(p *policy.Policy) []PolicyRow {
	var rows []PolicyRow
	row := func(k string, lines ...string) {
		if len(lines) == 0 && (k == "Turned Off" || k == "Required" || k == "Local") {
			return
		}
		if len(lines) == 0 {
			lines = []string{"none"}
		}
		r := PolicyRow{Label: k}
		for _, l := range lines {
			r.Lines = append(r.Lines, term.Sentence(l))
		}
		rows = append(rows, r)
	}

	if p.Image.Name != "" {
		row("Image", "new VMs boot "+p.Image.Name)
	}
	switch p.Image.MinTier {
	case policy.TierNative:
		row("Image Rule", "signed image required")
	case policy.TierOCI:
		row("Image Rule", "signed image, or container image pinned by digest")
	default:
		row("Image Rule", "image pinned by hash")
	}
	var pins []string
	for _, d := range p.Image.Digests {
		pins = append(pins, shortDigest(d))
	}
	if len(pins) == 0 {
		pins = []string{"none (any image that meets the rule)"}
	}
	row("Image Pins", pins...)

	row("vCPUs", strconv.Itoa(p.Resources.VCPUs))
	row("Memory", term.SizeMiB(p.Resources.MemoryMiB))
	if p.Resources.ScratchMiB > 0 {
		row("Scratch", term.SizeMiB(p.Resources.ScratchMiB))
	}
	if p.Resources.VaultMiB > 0 {
		row("Vault", term.SizeMiB(p.Resources.VaultMiB))
	}
	var boot []string
	if p.Boot.Kernel != "" {
		boot = append(boot, strings.ToUpper(p.Boot.Kernel)+" kernel")
	} else {
		boot = append(boot, "kernel of the image")
	}
	if p.Boot.Disk == policy.DiskEphemeral {
		boot = append(boot, "fresh disk copy for each run")
	}
	row("Boot", strings.Join(boot, ", "))
	if p.GPU.Mode == policy.GPUVFIO {
		gpu := strings.Join(p.GPU.Devices, " ")
		if p.GPU.Card != "" {
			gpu = "card " + p.GPU.Card
		}
		if p.GPU.Driver != "" {
			gpu += ", driver " + p.GPU.Driver
		}
		row("GPU", gpu)
	} else {
		row("GPU", "none")
	}

	var out []string
	if p.Network.FullInternet() {
		out = append(out, policy.FullInternetNote)
	}
	for _, e := range p.Network.Egress {
		dest := e.Host
		if e.CIDR != "" {
			dest = e.CIDR
		}
		switch {
		case dest == policy.AnyHost:
			dest = anySite
		case strings.HasPrefix(dest, "*."):
			dest = "any site under " + dest[2:]
		}
		if e.Internal {
			dest += " (private network)"
		}
		how := "full access"
		if e.Access == policy.AccessReadOnly {
			how = "read only"
		}
		out = append(out, fmt.Sprintf("%s, %s: %s", how, portList(e.Ports), dest))
	}
	row("Internet", out...)
	var local []string
	for _, h := range p.Network.HostServices {
		addr := h.Address
		if addr == "" {
			addr = "127.0.0.1"
		}
		local = append(local, fmt.Sprintf("%s:%d, as %s", addr, h.Port, policy.HostDomain))
	}
	row("This Host", local...)
	var ports []string
	for _, l := range p.Network.LocalPorts {
		to := l.To
		if to == policy.PeerHost {
			to = policy.HostDomain
		}
		ports = append(ports, fmt.Sprintf("127.0.0.1:%d in the VM leads to %s, port %d", l.Local, to, l.Port))
	}
	row("Local", ports...)

	var limits []string
	if b := p.Network.Bandwidth; b != nil {
		var l []string
		if b.UpMbit > 0 {
			l = append(l, fmt.Sprintf("%d Mbit/s out", b.UpMbit))
		}
		if b.DownMbit > 0 {
			l = append(l, fmt.Sprintf("%d Mbit/s in", b.DownMbit))
		}
		limits = append(limits, "speed: up to "+strings.Join(l, ", "))
	}
	if b := p.Network.ByteBudget; b != nil {
		var l []string
		if b.UploadMiB > 0 {
			l = append(l, term.SizeMiB(b.UploadMiB)+" out")
		}
		if b.DownloadMiB > 0 {
			l = append(l, term.SizeMiB(b.DownloadMiB)+" in")
		}
		per := map[string]string{policy.BudgetRun: "per run", policy.BudgetHour: "per hour", policy.BudgetDay: "per day"}[b.Period]
		if b.PerDestination {
			per += ", for each destination"
			if slices.ContainsFunc(p.Network.Egress, func(e policy.EgressRule) bool { return e.Host == policy.AnyHost }) {
				per += " (any public site counts as one)"
			}
		}
		limits = append(limits, "data: "+strings.Join(l, ", ")+" "+per)
	}
	if n := p.Network.InspectRequestsPerMinute; n > 0 {
		limits = append(limits, fmt.Sprintf("requests: %d per minute to each site", n))
	}
	if r := p.Network.ConnectRate; r != nil && *r != policy.DefaultConnectRate {
		limits = append(limits, fmt.Sprintf("connections: %d per second, bursts of %d", r.PerSecond, r.Burst))
	} else {
		limits = append(limits, "connections: default limit")
	}
	row("Limits", limits...)

	var calls, serves []string
	for _, r := range p.Network.Routes {
		calls = append(calls, fmt.Sprintf("%s, port %d", r.To, r.Port))
	}
	for _, r := range p.Network.Remote {
		calls = append(calls, fmt.Sprintf("%s.%s, port %d (remote)", r.VM, r.Peer, r.Port))
	}
	row("Calls", calls...)
	for _, l := range p.Network.Listen {
		serves = append(serves, fmt.Sprintf("port %d, for %s", l.Port, strings.Join(l.From, ", ")))
	}
	if p.Network.HostExec {
		serves = append(serves, HostExecServes)
	}
	row("Serves", serves...)

	var secrets []string
	for _, s := range p.Network.Secrets {
		name := s.Name
		if s.Type != "" {
			name += " (" + s.Type.Label() + ")"
		}
		if s.Verify {
			secrets = append(secrets, fmt.Sprintf("%s: real value in %s", name, s.Env))
		} else {
			secrets = append(secrets, fmt.Sprintf("%s: placeholder in %s, real value sent only to %s", name, s.Env, strings.Join(s.Hosts, ", ")))
		}
	}
	row("Secrets", secrets...)

	var vols []string
	for _, v := range p.Volumes {
		vols = append(vols, fmt.Sprintf("%s at %s, read only", v.Name, v.Mount))
	}
	row("Volumes", vols...)

	row("Required", policyRequired(p)...)
	row("Turned Off", policyOptOuts(p)...)
	return rows
}

// policyRequired names the protections a policy requires: the VM does not
// start on a host that cannot give them. The labels match policyOptOuts.
func policyRequired(p *policy.Policy) []string {
	var out []string
	add := func(cond bool, label string) {
		if cond {
			out = append(out, label)
		}
	}
	add(p.Image.RollbackProtection == policy.RollbackRequired, "Rollback")
	add(p.Resources.ScratchEncryption == policy.ScratchEncryptRequired, "Scratch")
	add(p.Boot.TPM == policy.TPMRequired, "TPM")
	add(p.GPU.VRAMWipe == policy.VRAMWipeRequired, "VRAM Wipe")
	add(p.Network.SecureChannel == policy.SecureRequired, "Channel")
	add(p.Network.EndToEnd == policy.EndToEndRequired, "E2E")
	return out
}

// policyOptOuts names the protections a policy turns off on purpose, with
// the labels the start rows and the dashboard use.
func policyOptOuts(p *policy.Policy) []string {
	var out []string
	add := func(cond bool, label string) {
		if cond {
			out = append(out, label)
		}
	}
	const off = "off_insecure"
	add(p.Image.RollbackProtection == off, "Rollback")
	add(p.Image.DiskVerify == off, "Disk Hash")
	add(p.Resources.ScratchEncryption == off, "Scratch")
	add(p.Resources.VaultSeal == off, "Vault")
	add(p.Boot.TPM == off, "TPM")
	add(p.GPU.VRAMWipe == off, "VRAM Wipe")
	add(p.Network.SecureChannel == off, "Channel")
	add(p.Network.EndToEnd == off, "E2E")
	return out
}

// DebianSources are the hosts of the "debian" network preset: Debian's
// archive, for apt, and its snapshot archive, which keeps the exact packages
// a Debian machine's first start installs.
var DebianSources = []string{"deb.debian.org", "snapshot.debian.org"}

// WebFullPorts are the ports of the "web-full" network preset: the web, and
// SSH for Git.
var WebFullPorts = []int{22, 80, 443}

// NetworkChoice is one way a new policy can reach the Internet. policy new,
// and the dashboard's New Policy and New VM forms, offer the same choices.
type NetworkChoice struct {
	ID, Label, Note string
	Hosts           bool // the choice needs HOST:PORT rules
}

// NetworkChoices lists the choices in the order the forms show them.
var NetworkChoices = []NetworkChoice{
	{ID: "none", Label: "None", Note: "No Internet Access"},
	{ID: "web-read", Label: "Web Read-Only", Note: "Any Website, Read-Only"},
	{ID: "debian", Label: "Debian Sources", Note: "Debian Software Sources, Download-Only"},
	{ID: "named-read", Label: "Named Hosts · Read-Only", Note: "Only the Hosts Given, Read-Only", Hosts: true},
	{ID: "named-full", Label: "Named Hosts · Full Access", Note: "Only the Hosts Given, Full Access", Hosts: true},
	{ID: "web-full", Label: "Full Internet", Note: "Can Send Data to Any Site"},
}

// HostsPrompt asks for the hosts of a Named Hosts choice.
const HostsPrompt = "Hosts, as HOST:PORT separated by spaces:"

// ChoicePolicy builds the policy for one of NetworkChoices.
func ChoicePolicy(name, id string, hosts []string, vcpus, mem, scratch int) (*policy.Policy, error) {
	switch id {
	case "named-read", "named-full":
		if len(hosts) == 0 {
			return nil, errors.New("named hosts need at least one HOST:PORT")
		}
		if id == "named-read" {
			return PresetPolicy(name, "", hosts, nil, vcpus, mem, scratch)
		}
		return PresetPolicy(name, "", nil, hosts, vcpus, mem, scratch)
	}
	return PresetPolicy(name, id, nil, nil, vcpus, mem, scratch)
}

// PresetPolicy builds and validates a policy from a network preset ("" for
// none) and HOST:PORT[,PORT] rules with read-only and with full access.
// Every rule states its access: nothing is full access by default.
func PresetPolicy(name, preset string, read, full []string, vcpus, mem, scratch int) (*policy.Policy, error) {
	p := policy.Policy{
		Version:   policy.Version,
		Name:      name,
		Image:     policy.Image{MinTier: policy.TierNative},
		Resources: policy.Resources{VCPUs: vcpus, MemoryMiB: mem, ScratchMiB: scratch},
		GPU:       policy.GPU{Mode: policy.GPUNone},
	}
	switch preset {
	case "":
	case "none":
		if len(read)+len(full) > 0 {
			return nil, &HintError{Msg: "-network none allows no Internet access, so it takes no -allow-read or -allow-full", Hint: "Leave out -network none"}
		}
	case "web-read":
		p.Network.Egress = append(p.Network.Egress, policy.EgressRule{Host: policy.AnyHost, Ports: []int{80, 443}, Access: policy.AccessReadOnly})
	case "web-full":
		p.Network.Egress = append(p.Network.Egress, policy.EgressRule{Host: policy.AnyHost, Ports: WebFullPorts, Access: policy.AccessFull})
	case "debian":
		for _, h := range DebianSources {
			p.Network.Egress = append(p.Network.Egress, policy.EgressRule{Host: h, Ports: []int{443}, Access: policy.AccessReadOnly})
		}
	default:
		return nil, fmt.Errorf("%q is not a network preset (none, web-read, web-full or debian)", preset)
	}
	add := func(s, access string) error {
		r, err := ParseEgress(s)
		if err != nil {
			return err
		}
		if r.Host != "" && !strings.Contains(r.Host, ".") && len(r.Ports) > 0 &&
			(policy.ValidName(r.Host) || r.Host == policy.PeerHost) {
			e := &HintError{Msg: fmt.Sprintf("%s does not name an Internet host", s)}
			switch r.Host {
			case policy.PeerHost:
				e.Hint = fmt.Sprintf("To reach port %d on this host, add {\"port\": %d} to network.host_services. The host firewall must also allow it: scuro firewall allow-host-port %d", r.Ports[0], r.Ports[0], r.Ports[0])
			case name:
				e.Hint = fmt.Sprintf("The VM %s reaches its own services at 127.0.0.1", name)
			default:
				e.Hint = fmt.Sprintf("To call the VM %s, add {\"to\": \"%s\", \"port\": %d} to network.routes. That VM must list %s in its network.listen", r.Host, r.Host, r.Ports[0], name)
			}
			return e
		}
		switch {
		case r.Host == policy.AnyHost && access == policy.AccessReadOnly:
			return &HintError{Msg: fmt.Sprintf("%s names every host, not a named host", s), Hint: "For read-only access to any public site, use -network web-read"}
		case r.CIDR != "" && access == policy.AccessReadOnly:
			return &HintError{Msg: fmt.Sprintf("%s is an address range. Read-only access needs a host name", s), Hint: "Use -allow-full for an address range"}
		}
		r.Access = access
		for _, e := range p.Network.Egress {
			if e.Host != r.Host || e.CIDR != r.CIDR || !slices.ContainsFunc(e.Ports, func(port int) bool { return slices.Contains(r.Ports, port) }) {
				continue
			}
			if e.Access != r.Access {
				return fmt.Errorf("%s is given both read-only and full access", s)
			}
			if slices.Equal(e.Ports, r.Ports) {
				return nil // the same rule twice
			}
		}
		p.Network.Egress = append(p.Network.Egress, r)
		return nil
	}
	for _, s := range read {
		if err := add(s, policy.AccessReadOnly); err != nil {
			return nil, err
		}
	}
	for _, s := range full {
		if err := add(s, policy.AccessFull); err != nil {
			return nil, err
		}
	}
	data, err := MarshalPolicy(&p)
	if err != nil {
		return nil, err
	}
	return policy.Parse(data)
}
