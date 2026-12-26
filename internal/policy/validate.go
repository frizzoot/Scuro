package policy

import (
	"errors"
	"fmt"
	"strings"
)

// Resource bounds. These are sanity limits, not tuning advice.
const (
	maxVCPUs      = 64
	minMemoryMiB  = 32
	minGPUMemMiB  = 512
	maxMemoryMiB  = 1 << 20 // 1 TiB
	maxScratchMiB = 1 << 20
	minVaultMiB   = 16
	maxGPUDevices = 8
	maxRate       = 1000
	maxBurst      = 10000
)

// Validate checks every field of p and fills in defaults (egress protocol,
// connect rate). It returns all problems found, joined, so a user can fix a
// file in one pass.
func Validate(p *Policy) error {
	var errs []error
	add := func(format string, a ...any) {
		errs = append(errs, fmt.Errorf(format, a...))
	}

	if p.Version != Version {
		add("version: got %d, this build supports %d", p.Version, Version)
	}
	if !validName(p.Name) {
		add("name: %q must be 1-63 chars of a-z, 0-9 and '-', starting with a letter", p.Name)
	}

	// Image.
	if p.Image.Name != "" && !ValidImageName(p.Image.Name) {
		add("image.name: %q is not an image name: 1-64 characters of a-z, 0-9, '-', '_' and '.'", p.Image.Name)
	}
	if p.Image.MinTier.rank() == 0 {
		if p.Image.MinTier == "" {
			add("image.min_tier: is required. Use native, oci or fullvm")
		} else {
			add("image.min_tier: %q is not one of native, oci, fullvm", p.Image.MinTier)
		}
	}
	switch p.Image.RollbackProtection {
	case "", RollbackRequired, RollbackOff:
	default:
		add("image.rollback_protection: %q is not one of %s, %s (leave it out for the default, on)", p.Image.RollbackProtection, RollbackRequired, RollbackOff)
	}
	switch p.Image.DiskVerify {
	case "", DiskVerifyOff:
	default:
		add("image.disk_verify: %q is not %s (leave it out for the default, on)", p.Image.DiskVerify, DiskVerifyOff)
	}
	switch p.Boot.Disk {
	case "", DiskEphemeral:
	default:
		add("boot.disk: %q is not %s (leave it out to keep the disk between runs)", p.Boot.Disk, DiskEphemeral)
	}
	if p.Image.MinTier != TierNative && p.Image.MinTier.rank() > 0 && len(p.Image.Digests) == 0 {
		add("image.digests: required when min_tier is %q, because those tiers are trusted only by digest", p.Image.MinTier)
	}
	seen := map[string]bool{}
	for i, d := range p.Image.Digests {
		if !validDigest(d) {
			add("image.digests[%d]: %q is not sha256:<64 lowercase hex>", i, d)
		}
		if seen[d] {
			add("image.digests[%d]: duplicate %q", i, d)
		}
		seen[d] = true
	}

	if p.Name == PeerHost {
		add("name: %q is reserved for the host", p.Name)
	}

	// Volumes. The mount points are directories every image ships, and a fixed
	// list keeps a volume from being mounted over part of the system.
	volNames, volMounts := map[string]bool{}, map[string]bool{}
	for i, v := range p.Volumes {
		if !validName(v.Name) {
			add("volumes[%d].name: %q must be 1-63 chars of a-z, 0-9 and '-', starting with a letter", i, v.Name)
		}
		if volNames[v.Name] {
			add("volumes[%d].name: duplicate %q", i, v.Name)
		}
		volNames[v.Name] = true
		if v.Mount != "/models" && v.Mount != "/data" {
			add("volumes[%d].mount: %q must be /models or /data", i, v.Mount)
		}
		if volMounts[v.Mount] {
			add("volumes[%d].mount: %q is used twice", i, v.Mount)
		}
		volMounts[v.Mount] = true
	}

	// Resources.
	r := p.Resources
	if r.VCPUs == 0 {
		add("resources.vcpus: is required. Use 1-%d", maxVCPUs)
	} else if r.VCPUs < 1 || r.VCPUs > maxVCPUs {
		add("resources.vcpus: %d is outside 1-%d", r.VCPUs, maxVCPUs)
	}
	if r.MemoryMiB == 0 {
		add("resources.memory_mib: is required. Use %d-%d", minMemoryMiB, maxMemoryMiB)
	} else if r.MemoryMiB < minMemoryMiB || r.MemoryMiB > maxMemoryMiB {
		add("resources.memory_mib: %d is outside %d-%d", r.MemoryMiB, minMemoryMiB, maxMemoryMiB)
	}
	if r.ScratchMiB < 0 || r.ScratchMiB > maxScratchMiB {
		add("resources.scratch_mib: %d is outside 0-%d", r.ScratchMiB, maxScratchMiB)
	}
	switch r.ScratchEncryption {
	case "", ScratchEncryptRequired, ScratchEncryptOff:
	default:
		add("resources.scratch_encryption: %q is not one of %s, %s (leave it out for the default, on)", r.ScratchEncryption, ScratchEncryptRequired, ScratchEncryptOff)
	}
	if r.VaultMiB != 0 && (r.VaultMiB < minVaultMiB || r.VaultMiB > maxScratchMiB) {
		add("resources.vault_mib: %d is outside %d-%d (or omit it)", r.VaultMiB, minVaultMiB, maxScratchMiB)
	}
	switch r.VaultSeal {
	case "", VaultSealOff:
	default:
		add("resources.vault_seal: %q is not %s (leave it out for the default: sealed to the virtual TPM)", r.VaultSeal, VaultSealOff)
	}
	if r.VaultSeal != "" && r.VaultMiB == 0 {
		add("resources.vault_seal: set without resources.vault_mib")
	}
	if r.VaultMiB > 0 && r.VaultSeal == "" {
		if p.Boot.TPM == TPMOff {
			add("resources.vault_mib: the vault's key is sealed in the virtual TPM, which boot.tpm turns off (or set resources.vault_seal to %q)", VaultSealOff)
		}
		if p.Network.SecureChannel == SecureOff {
			add("resources.vault_mib: the vault's key is sealed in the virtual TPM, which needs the secure channel that this policy turns off (or set resources.vault_seal to %q)", VaultSealOff)
		}
	}
	switch p.Boot.TPM {
	case "", TPMRequired, TPMOff:
	default:
		add("boot.tpm: %q is not one of %s, %s (leave it out for the default, on)", p.Boot.TPM, TPMRequired, TPMOff)
	}
	switch p.Boot.Kernel {
	case "", KernelCPU, KernelGPU:
		if p.Boot.Kernel != "" && p.Boot.Disk != "" {
			add("boot.kernel: imported disk images boot their own kernel")
		}
	default:
		add("boot.kernel: %q is not one of %s, %s (leave it out for the image's own kernel)", p.Boot.Kernel, KernelCPU, KernelGPU)
	}
	if p.Boot.TPM == TPMRequired && p.Network.SecureChannel == SecureOff {
		add("boot.tpm: \"required\" needs the secure channel, which this policy turns off (attestation is checked over it)")
	}
	if r.MaxPIDs != 0 {
		add("resources.max_pids: workload process limits are not implemented; omit this field (host QEMU thread limits do not limit guest processes)")
	}

	// GPU.
	switch p.GPU.Mode {
	case GPUNone:
		if len(p.GPU.Devices) != 0 {
			add("gpu.devices: must be empty when mode is \"none\"")
		}
		if p.GPU.Card != "" {
			add("gpu.card: must be empty when mode is \"none\"")
		}
	case GPUVFIO:
		switch {
		case p.GPU.Card != "" && len(p.GPU.Devices) != 0:
			add("gpu: set card or devices, not both")
		case p.GPU.Card != "":
			if p.GPU.Card != GPUCardAuto && !ValidPCIAddr(p.GPU.Card) {
				add("gpu.card: %q is not \"auto\" or a PCI address like 0000:01:00.0", p.GPU.Card)
			}
		default:
			if n := len(p.GPU.Devices); n < 1 || n > maxGPUDevices {
				add("gpu.devices: mode \"vfio\" needs a card, or 1-%d PCI addresses, got %d", maxGPUDevices, n)
			}
		}
		if r.MemoryMiB < minGPUMemMiB {
			add("resources.memory_mib: GPU guests need at least %d", minGPUMemMiB)
		}
		seen := map[string]bool{}
		for i, d := range p.GPU.Devices {
			if !ValidPCIAddr(d) {
				add("gpu.devices[%d]: %q is not a PCI address like 0000:01:00.0", i, d)
			}
			if seen[d] {
				add("gpu.devices[%d]: duplicate %q", i, d)
			}
			seen[d] = true
		}
	default:
		if p.GPU.Mode == "" {
			add("gpu.mode: is required. Use none or vfio")
		} else {
			add("gpu.mode: %q is not one of none, vfio", p.GPU.Mode)
		}
	}

	switch p.GPU.VRAMWipe {
	case "", VRAMWipeRequired, VRAMWipeOff:
		if p.GPU.VRAMWipe != "" && p.GPU.Mode != GPUVFIO {
			add("gpu.vram_wipe: only applies when gpu.mode is \"vfio\"")
		}
	default:
		add("gpu.vram_wipe: %q is not one of %s, %s (leave it out for the default, on)", p.GPU.VRAMWipe, VRAMWipeRequired, VRAMWipeOff)
	}

	if d := p.GPU.Driver; d != "" {
		if !ValidName(d) {
			add("gpu.driver: %q is not a volume name", d)
		}
		if p.GPU.Mode != GPUVFIO {
			add("gpu.driver: only applies when gpu.mode is \"vfio\"")
		}
		if p.Boot.Kernel != KernelGPU {
			add("gpu.driver: the driver's modules are signed for the GPU kernel; set boot.kernel to \"gpu\"")
		}
		for _, v := range p.Volumes {
			if v.Name == d {
				add("gpu.driver: %s is also listed in volumes", d)
			}
		}
	}

	// Network.
	n := &p.Network
	if len(n.Egress) > MaxEgressRules {
		add("network.egress: %d rules, limit is %d", len(n.Egress), MaxEgressRules)
	}
	for i := range n.Egress {
		e := &n.Egress[i]
		where := fmt.Sprintf("network.egress[%d]", i)
		switch {
		case e.Host != "" && e.CIDR != "":
			add("%s: set host or cidr, not both", where)
		case e.Host == "*":
			if e.Access != AccessReadOnly {
				add("%s.host: \"*\" (any public name) is allowed only with \"access\": \"read_only\"", where)
			}
		case e.Host == HostDomain:
			add("%s.host: %q is this machine; use network.host_services to reach one of its ports", where, e.Host)
		case e.Host != "":
			if err := checkHost(e.Host); err != nil {
				add("%s.host: %v", where, err)
			}
		case e.CIDR != "" && e.Internal:
			if err := checkInternalCIDR(e.CIDR); err != nil {
				add("%s.cidr: %v", where, err)
			}
		case e.CIDR != "":
			if err := checkCIDR(e.CIDR); err != nil {
				add("%s.cidr: %v", where, err)
			}
		default:
			add("%s: needs host or cidr", where)
		}
		if e.Internal && e.CIDR == "" {
			add("%s.internal: only a cidr rule can open a private range", where)
		}
		if err := checkPorts(e.Ports); err != nil {
			add("%s.ports: %v", where, err)
		}
		switch e.Access {
		case "":
			add("%s.access: missing. Write %q or %q", where, AccessReadOnly, AccessFull)
		case AccessFull:
		case AccessReadOnly:
			if e.CIDR != "" {
				add("%s.access: read_only needs a host rule; the router checks the name in the request against it", where)
			}
		default:
			add("%s.access: %q is not one of %s, %s", where, e.Access, AccessReadOnly, AccessFull)
		}
		switch e.Protocol {
		case "":
			e.Protocol = ProtoTCP
		case ProtoTCP:
		default:
			add("%s.protocol: %q is not allowed; schema version 1 is TCP only (UDP and QUIC are denied)", where, e.Protocol)
		}
	}

	if len(n.Routes) > MaxRoutes {
		add("network.routes: %d routes, limit is %d", len(n.Routes), MaxRoutes)
	}
	seenRoute := map[Route]bool{}
	for i, rt := range n.Routes {
		where := fmt.Sprintf("network.routes[%d]", i)
		if !validName(rt.To) {
			add("%s.to: %q is not a workload name", where, rt.To)
		} else if rt.To == p.Name {
			add("%s.to: a workload cannot route to itself", where)
		} else if rt.To == PeerHost {
			add("%s.to: %q is not a workload; the host's services are not reachable from a VM", where, rt.To)
		}
		if !validPort(rt.Port) {
			add("%s.port: %d is outside 1-65535", where, rt.Port)
		}
		if seenRoute[rt] {
			add("%s: duplicate route", where)
		}
		seenRoute[rt] = true
	}

	if len(n.Listen) > MaxRoutes {
		add("network.listen: %d entries, limit is %d", len(n.Listen), MaxRoutes)
	}
	seenPort := map[int]bool{}
	for i, l := range n.Listen {
		where := fmt.Sprintf("network.listen[%d]", i)
		if !validPort(l.Port) {
			add("%s.port: %d is outside 1-65535", where, l.Port)
		}
		if seenPort[l.Port] {
			add("%s.port: %d is listed twice", where, l.Port)
		}
		seenPort[l.Port] = true
		if len(l.From) == 0 || len(l.From) > MaxRoutes {
			add("%s.from: needs 1-%d workload names", where, MaxRoutes)
		}
		seenFrom := map[string]bool{}
		for j, f := range l.From {
			if strings.Contains(f, "/") {
				if _, _, ok := SplitRemoteFrom(f); !ok {
					add("%s.from[%d]: %q is not PEER/NAME (a paired host and a workload on it)", where, j, f)
				}
			} else if !validName(f) {
				add("%s.from[%d]: %q is not a workload name", where, j, f)
			} else if f == p.Name {
				add("%s.from[%d]: a workload cannot listen for itself", where, j)
			}
			if seenFrom[f] {
				add("%s.from[%d]: duplicate %q", where, j, f)
			}
			seenFrom[f] = true
		}
	}

	if len(n.Remote) > MaxRoutes {
		add("network.remote: %d entries, limit is %d", len(n.Remote), MaxRoutes)
	}
	seenRemote := map[RemoteRoute]bool{}
	for i, rr := range n.Remote {
		where := fmt.Sprintf("network.remote[%d]", i)
		if !validName(rr.Peer) {
			add("%s.peer: %q is not a peer name (see: scuro peer ls)", where, rr.Peer)
		}
		if !validName(rr.VM) || rr.VM == PeerHost {
			add("%s.vm: %q is not a workload name", where, rr.VM)
		}
		if !validPort(rr.Port) {
			add("%s.port: %d is outside 1-65535", where, rr.Port)
		}
		if seenRemote[rr] {
			add("%s: duplicate remote route", where)
		}
		seenRemote[rr] = true
	}

	validateHostServices(n, add)
	validateLocalPorts(n, p.Name, add)

	if n.InspectRequestsPerMinute < 0 || n.InspectRequestsPerMinute > MaxInspectRPM {
		add("network.inspect_requests_per_minute: %d is outside 0-%d", n.InspectRequestsPerMinute, MaxInspectRPM)
	}

	if b := n.Bandwidth; b != nil {
		if b.UpMbit < 0 || b.UpMbit > MaxBandwidthMbit {
			add("network.bandwidth.up_mbit: %d is outside 0-%d", b.UpMbit, MaxBandwidthMbit)
		}
		if b.DownMbit < 0 || b.DownMbit > MaxBandwidthMbit {
			add("network.bandwidth.down_mbit: %d is outside 0-%d", b.DownMbit, MaxBandwidthMbit)
		}
		if b.UpMbit == 0 && b.DownMbit == 0 {
			add("network.bandwidth: set up_mbit or down_mbit (or leave bandwidth out for no limit)")
		}
	}
	if b := n.ByteBudget; b != nil {
		if b.UploadMiB < 0 || b.UploadMiB > MaxBudgetMiB {
			add("network.byte_budget.upload_mib: %d is outside 0-%d", b.UploadMiB, MaxBudgetMiB)
		}
		if b.DownloadMiB < 0 || b.DownloadMiB > MaxBudgetMiB {
			add("network.byte_budget.download_mib: %d is outside 0-%d", b.DownloadMiB, MaxBudgetMiB)
		}
		if b.UploadMiB == 0 && b.DownloadMiB == 0 {
			add("network.byte_budget: set upload_mib or download_mib (or leave byte_budget out for no limit)")
		}
		switch b.Period {
		case "":
			b.Period = BudgetRun
		case BudgetRun, BudgetHour, BudgetDay:
		default:
			add("network.byte_budget.period: %q is not one of %s, %s, %s (leave it out for run)", b.Period, BudgetRun, BudgetHour, BudgetDay)
		}
		if b.PerDestination && len(n.Egress) == 0 {
			add("network.byte_budget.per_destination: the VM has no egress rules to count per destination")
		}
	}

	validateSecrets(n, add)

	switch n.SecureChannel {
	case "", SecureRequired, SecureOff:
	default:
		add("network.secure_channel: %q is not one of %s, %s (leave it out for the default, on)", n.SecureChannel, SecureRequired, SecureOff)
	}
	switch n.EndToEnd {
	case "", EndToEndRequired, EndToEndOff:
	default:
		add("network.end_to_end: %q is not one of %s, %s (leave it out for the default, on)", n.EndToEnd, EndToEndRequired, EndToEndOff)
	}

	if n.ConnectRate == nil {
		def := DefaultConnectRate
		n.ConnectRate = &def
	} else {
		cr := n.ConnectRate
		if cr.PerSecond < 1 || cr.PerSecond > maxRate {
			add("network.connect_rate.per_second: %d is outside 1-%d", cr.PerSecond, maxRate)
		}
		if cr.Burst < cr.PerSecond || cr.Burst > maxBurst {
			add("network.connect_rate.burst: %d must be between per_second and %d", cr.Burst, maxBurst)
		}
	}

	if len(errs) == 0 {
		return nil
	}
	return fmt.Errorf("policy %q is invalid:\n  %w", p.Name, indentJoin(errs))
}

func indentJoin(errs []error) error {
	msgs := make([]string, len(errs))
	for i, e := range errs {
		msgs[i] = e.Error()
	}
	return errors.New(strings.Join(msgs, "\n  "))
}

// ValidName reports whether s can be a VM name: a DNS label that starts
// with a letter and has no trailing '-'. Safe to use in file names.
func ValidName(s string) bool { return validName(s) }

// ValidImageName says whether s can name an installed image: 1-64
// characters of a-z, 0-9, '-' and '_', and '.' after the first. It can never
// carry a path separator or start with a dot. helperipc.ValidImageName is
// this rule.
func ValidImageName(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || (c == '.' && i > 0)) {
			return false
		}
	}
	return true
}

// validName: a DNS label that starts with a letter and has no trailing '-'.
func validName(s string) bool {
	if len(s) < 1 || len(s) > 63 || s[0] < 'a' || s[0] > 'z' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func validDigest(s string) bool {
	hex, ok := strings.CutPrefix(s, "sha256:")
	if !ok || len(hex) != 64 {
		return false
	}
	for i := 0; i < len(hex); i++ {
		c := hex[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// ValidPCIAddr checks the full domain:bus:device.function form, lowercase.
func ValidPCIAddr(s string) bool {
	// dddd:bb:dd.f
	if len(s) != 12 || s[4] != ':' || s[7] != ':' || s[10] != '.' {
		return false
	}
	for _, i := range []int{0, 1, 2, 3, 5, 6, 8, 9} {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	// Device is 5 bits (00-1f), function is 3 bits (0-7).
	if s[8] > '1' {
		return false
	}
	return s[11] >= '0' && s[11] <= '7'
}

// Names that resolve to this host or its local network in common setups.
// The router also checks resolved addresses, so this is an early, readable
// error rather than the enforcement point.
var localSuffixes = []string{"localhost", "local", "internal", "home.arpa", "lan", "intranet"}

// reservedEnv are variables a secret may not use: the agent or the image sets
// them, and a placeholder there would break the VM or hide the swap.
var reservedEnv = map[string]bool{
	"PATH": true, "HOME": true, "SSL_CERT_FILE": true, "CURL_CA_BUNDLE": true,
	"REQUESTS_CA_BUNDLE": true, "GIT_SSL_CAINFO": true, "CARGO_HTTP_CAINFO": true, "NODE_EXTRA_CA_CERTS": true,
}

// forbiddenHeaders carry framing or routing; the router decides them.
var forbiddenHeaders = map[string]bool{
	"host": true, "content-length": true, "transfer-encoding": true, "connection": true,
	"upgrade": true, "expect": true, "te": true, "trailer": true, "keep-alive": true,
}

// guestProxyPorts are taken by the agent's own proxies.
var guestProxyPorts = map[int]bool{1080: true, 3128: true}

// VMDomain marks a host as another VM (NAME.scuro), as in the guest proxy.
const VMDomain = ".scuro"
