// Package policy defines Scuro's per-workload policy file: a versioned,
// strict JSON document that states what image tier a workload must come
// from, what resources and GPU it gets, and where its traffic may go.
//
// Parsing is deliberately unforgiving. Unknown fields, duplicate keys,
// trailing data and oversized documents are all rejected, and every value is
// checked by Validate before a policy is used. Anything not granted here is
// denied.
package policy

import (
	"slices"
	"strings"

	"scuro/internal/credential"
)

// Version is the only schema version this build understands.
const Version = 1

// MaxSize is the largest policy document accepted, in bytes.
const MaxSize = 64 << 10

// Limits on list sizes, so a policy cannot make the router do unbounded work.
const (
	MaxEgressRules  = 256
	MaxRoutes       = 64
	MaxPortsPerRule = 32
)

// Policy is one workload's policy.
type Policy struct {
	// Version must equal policy.Version.
	Version int `json:"version"`
	// Name identifies the workload. It is also its identity for VM-to-VM
	// routes, so it must be unique on a host.
	Name      string    `json:"name"`
	Image     Image     `json:"image"`
	Resources Resources `json:"resources"`
	GPU       GPU       `json:"gpu"`
	Network   Network   `json:"network"`
	Volumes   []Volume  `json:"volumes,omitempty"`
	Boot      Boot      `json:"boot,omitempty"`
}

// Boot controls how the guest starts.
type Boot struct {
	// TPM gives the VM a virtual TPM, into which the guest agent records
	// what it booted (kernel command line with the image's and volumes'
	// dm-verity root hashes, agent, workload definition) before the workload
	// starts; `scuro attest` then checks a TPM-signed quote of it. Omitted:
	// on when the host has swtpm and the VM has a secure channel, otherwise
	// the VM runs unmeasured and the host says so. TPMRequired: refuse to
	// start without it. TPMOff: this VM opts out (no measured boot).
	TPM string `json:"tpm,omitempty"`
	// Disk is for imported disk images (see docs/import.md): the VM's own
	// copy of the signed disk. Omitted: persistent, kept between runs until
	// `scuro disk rm`. DiskEphemeral: a fresh copy for every run, deleted
	// when the VM stops.
	Disk string `json:"disk,omitempty"`
	// Kernel picks the guest kernel. Omitted: the kernel the image was built
	// with. KernelCPU or KernelGPU: the host's selected signed kernel of that
	// kind (`scuro kernel ls`), so one image runs on either.
	Kernel string `json:"kernel,omitempty"`
}

// Boot.Kernel values.
const (
	KernelCPU = "cpu"
	KernelGPU = "gpu"
)

// Boot.Disk values.
const DiskEphemeral = "ephemeral"

// Boot.TPM values.
const (
	TPMRequired = "required"
	TPMOff      = "off_insecure"
)

// Tier is an image provenance tier. Higher tiers carry stronger provenance.
type Tier string

const (
	TierFullVM Tier = "fullvm" // hash-pinned only
	TierOCI    Tier = "oci"    // digest-pinned and allowlisted
	TierNative Tier = "native" // signed UKI chain + dm-verity
)

// rank orders tiers by provenance strength; unknown tiers rank 0.
func (t Tier) rank() int {
	switch t {
	case TierFullVM:
		return 1
	case TierOCI:
		return 2
	case TierNative:
		return 3
	}
	return 0
}

// AtLeast reports whether t is at least as strong as min.
func (t Tier) AtLeast(min Tier) bool {
	return t.rank() > 0 && min.rank() > 0 && t.rank() >= min.rank()
}

// Image constrains which images the workload may boot.
type Image struct {
	// Name is the installed image a new VM made from this policy boots.
	// Omitted: the image named like the policy. A VM keeps the image it was
	// made with; a policy applied to it later does not change it.
	Name string `json:"name,omitempty"`
	// MinTier is the weakest provenance tier the workload may run from.
	MinTier Tier `json:"min_tier"`
	// Digests, if non-empty, pins exact images ("sha256:<64 hex>"). Native
	// images use the hash of the signed manifest bytes; imported disk images
	// use the raw template's hash. Required for the oci and fullvm tiers.
	Digests []string `json:"digests,omitempty"`
	// RollbackProtection controls the refusal of older builds of an image
	// (a release below the newest one this host has used). Omitted: on,
	// unless the whole host opted out. RollbackRequired: on even if the host
	// opted out, and the image must carry a release number. RollbackOff:
	// this workload opts out (insecure).
	RollbackProtection string `json:"rollback_protection,omitempty"`
	// DiskVerify controls the check of an imported disk image against its
	// signed hash when the VM's disk is made from it. Omitted: on.
	// DiskVerifyOff: this VM skips the hash check (insecure; the signature
	// and size are still checked).
	DiskVerify string `json:"disk_verify,omitempty"`
}

// DiskVerify values.
const DiskVerifyOff = "off_insecure"

// RollbackProtection values.
const (
	RollbackRequired = "required"
	RollbackOff      = "off_insecure"
)

// Resources are the per-VM limits enforced through QEMU and cgroups.
type Resources struct {
	VCPUs      int `json:"vcpus"`
	MemoryMiB  int `json:"memory_mib"`
	ScratchMiB int `json:"scratch_mib,omitempty"`
	// ScratchEncryption controls encryption of the scratch disk inside the
	// guest (dm-crypt, a fresh key per run that never leaves guest memory).
	// Omitted: on, unless the whole host opted out. ScratchEncryptRequired:
	// on even if the host opted out. ScratchEncryptOff: this VM opts out
	// (insecure; guest data reaches the host disk in plain text).
	ScratchEncryption string `json:"scratch_encryption,omitempty"`
	// VaultMiB is the size of a persistent disk (the vault), mounted at
	// /vault, that outlives the VM until it is removed. 0: none.
	VaultMiB int `json:"vault_mib,omitempty"`
	// VaultSeal controls how the vault is protected. Omitted: encrypted,
	// with the key sealed in the VM's virtual TPM to the boot's measurements
	// (the VM needs a vTPM, or it does not start). VaultSealOff: this VM
	// opts out (insecure; the vault is plain text on the host disk).
	VaultSeal string `json:"vault_seal,omitempty"`
	// MaxPIDs is reserved; nonzero values are rejected until guest process
	// limits are implemented. The host cgroup bounds QEMU threads separately.
	MaxPIDs int `json:"max_pids,omitempty"`
}

// VaultSeal values.
const VaultSealOff = "off_insecure"

// ScratchEncryption values.
const (
	ScratchEncryptRequired = "required"
	ScratchEncryptOff      = "off_insecure"
)

// ScratchEncrypted reports whether a VM with this policy gets an encrypted
// scratch disk, given whether the whole host opted out.
func (r Resources) ScratchEncrypted(hostOff bool) bool {
	switch r.ScratchEncryption {
	case ScratchEncryptRequired:
		return true
	case ScratchEncryptOff:
		return false
	}
	return !hostOff
}

// PeerHost in a listen rule's "from" lets `scuro forward` on the host reach the
// port. No workload can have this name.
const PeerHost = "host"

// LoginPorts are the ports that Scuro knows as SSH, in the order of choice. A
// login on another port needs an explicit choice.
var LoginPorts = []int{22, 2222}

// Volume attaches an installed, signed read-only data volume.
type Volume struct {
	Name  string `json:"name"`
	Mount string `json:"mount"` // "/models" or "/data"
}

// GPUMode selects how, if at all, the workload gets a GPU.
type GPUMode string

const (
	GPUNone GPUMode = "none"
	GPUVFIO GPUMode = "vfio"
)

// GPU describes GPU access.
type GPU struct {
	Mode GPUMode `json:"mode"`
	// Devices lists PCI addresses ("0000:01:00.0") to pass through. Every
	// function in the device's IOMMU group must be listed; the preflight
	// check enforces that against the live host.
	Devices []string `json:"devices,omitempty"`
	// Card names the graphics card instead of listing its functions: "auto"
	// is the host's only card, or the one handed over with `scuro gpu take`
	// when there are several; a PCI address such as "0000:01:00.0" names one
	// card. The helper passes through the card and every other function in
	// its IOMMU group (its audio, USB and so on), never a bridge. Use either
	// card or devices, not both.
	Card string `json:"card,omitempty"`
	// VRAMWipe controls zeroing the GPU's memory when the VM ends, so the
	// next owner of the card cannot read this VM's data. Leave it out for
	// the default (on, unless the whole host opted out). VRAMWipeRequired:
	// on even if the host opted out. VRAMWipeOff: this VM skips the wipe;
	// insecure.
	VRAMWipe string `json:"vram_wipe,omitempty"`
	// Driver names a signed GPU driver volume (`scuro volume`, built by
	// images/gpu/build-driver.sh): kernel modules, firmware and the vendor's
	// user space for one driver version and one GPU kernel. The guest mounts
	// it read-only at /driver and loads the driver from it, so an image needs
	// no GPU software of its own. Needs boot.kernel "gpu".
	Driver string `json:"driver,omitempty"`
}

// GPUCardAuto picks the host's card for gpu.card.
const GPUCardAuto = "auto"

// VRAMWipe values.
const (
	VRAMWipeRequired = "required"
	VRAMWipeOff      = "off_insecure"
)

// Network is the egress and VM-to-VM policy. There is no default-allow
// switch: the default is always deny.
type Network struct {
	// Egress lists outbound destinations the workload may connect to.
	Egress []EgressRule `json:"egress,omitempty"`
	// Routes lists other Scuro VMs this workload may connect to.
	Routes []Route `json:"routes,omitempty"`
	// Remote lists VMs on other Scuro hosts, paired with `scuro peer`, this
	// workload may connect to as NAME.PEER.scuro. A remote route works only
	// when the other host's VM also listens for it (a listen "from" entry
	// "PEER/NAME" naming this host as PEER there, and this workload as NAME).
	Remote []RemoteRoute `json:"remote,omitempty"`
	// Listen lists vsock-proxied ports this workload serves to other VMs.
	// A route works only when the caller's Routes and the callee's Listen
	// both allow it.
	Listen []Listen `json:"listen,omitempty"`
	// HostExec lets the host run commands and copy files in this VM through
	// its guest agent (`scuro exec`, `scuro cp`), with no sshd and no network
	// card needed. Omitted: off. The commands run as the workload's
	// unprivileged user with its restrictions. Taking it away on a running VM
	// (`scuro policy apply`) closes the open sessions.
	HostExec bool `json:"host_exec,omitempty"`
	// ConnectRate caps connect requests per second from this VM.
	ConnectRate *Rate `json:"connect_rate,omitempty"`
	// SecureChannel controls the authenticated, encrypted link between this
	// VM's agent and the host router. Omitted: on, unless the whole host
	// opted out. SecureRequired: refuse to start without it. SecureOff: this
	// VM opts out (insecure, labelled as such everywhere it is shown).
	SecureChannel string `json:"secure_channel,omitempty"`
	// EndToEnd encrypts VM-to-VM streams from agent to agent, so the router
	// forwards only ciphertext (it still enforces routes). Omitted or
	// EndToEndRequired: on. EndToEndOff: this VM opts out (insecure, labelled as
	// such everywhere it is shown). A route works only between
	// two VMs that agree, so turning it off for one VM means turning it off
	// for every VM it talks to.
	EndToEnd string `json:"end_to_end,omitempty"`
	// InspectRequestsPerMinute caps the requests this VM may send to any one
	// host through read_only rules, which bounds how much can leave in URLs
	// and headers. 0: DefaultInspectRPM.
	InspectRequestsPerMinute int `json:"inspect_requests_per_minute,omitempty"`
	// Bandwidth caps how fast this VM's traffic to outside hosts may flow.
	// Omitted: no cap. Enforced by the router, outside the guest's reach.
	Bandwidth *Bandwidth `json:"bandwidth,omitempty"`
	// ByteBudget caps how much this VM may send to and receive from outside
	// hosts over a period. Omitted: no cap.
	ByteBudget *ByteBudget `json:"byte_budget,omitempty"`
	// Secrets swaps host-held credentials into requests (credential swap).
	// The guest only ever holds a random placeholder in an environment
	// variable; the router replaces it with the real value, set by
	// `scuro secret set`, in the named header of requests to the listed
	// hosts. Fixed when the VM starts.
	Secrets []SecretRule `json:"secrets,omitempty"`
	// HostServices opens single TCP ports of services on the machine that runs
	// Scuro (a model server on 127.0.0.1, say) to this VM as host.scuro:PORT.
	// Off unless listed: the host's own addresses are otherwise never
	// reachable. The host firewall must list the port too
	// (`scuro firewall allow-host-port`).
	HostServices []HostService `json:"host_services,omitempty"`
	// LocalPorts opens ports on 127.0.0.1 inside the guest that lead to a
	// host service ("to": "host") or to another VM, for programs that ignore
	// proxy settings. They are the policy's version of the image's vm_ports,
	// so adding one needs a VM restart but no image rebuild. Fixed when the VM
	// starts. The rules above still decide whether the connection is allowed.
	LocalPorts []LocalPort `json:"local_ports,omitempty"`
}

// LocalPort makes 127.0.0.1:Local in the guest reach Port on To.
type LocalPort struct {
	Local int `json:"local"`
	// To is PeerHost ("host", a host_services port) or the name of a VM
	// (which needs a route).
	To   string `json:"to"`
	Port int    `json:"port"`
}

// HostDomain is the name a VM uses for the machine it runs on, as in
// http://host.scuro:8080/. It is not DNS: the guest's agent hands it to the
// router, which connects to the address of the matching HostServices entry.
const HostDomain = "host.scuro"

// MaxHostServices bounds Network.HostServices.
const MaxHostServices = 16

// HostService is one port on this machine that a VM may connect to.
type HostService struct {
	// Port is the TCP port the service listens on.
	Port int `json:"port"`
	// Address is the local address the service listens on: loopback or one of
	// this machine's own addresses. Omitted: 127.0.0.1.
	Address string `json:"address,omitempty"`
}

// Bandwidth limits, in megabits per second, shared by all of the VM's streams
// to outside hosts (VM-to-VM traffic is not counted). A direction left at 0
// is unlimited. Bursts of up to one second at the limit pass at full speed.
type Bandwidth struct {
	// UpMbit limits traffic from the VM to the outside.
	UpMbit int `json:"up_mbit,omitempty"`
	// DownMbit limits traffic from the outside to the VM.
	DownMbit int `json:"down_mbit,omitempty"`
}

// ByteBudget limits total traffic to outside hosts. Streams are cut and new
// ones refused once a budget is used up, until the period turns over. A
// direction left at 0 is unlimited. Bytes are counted on the link to the
// guest (TLS overhead included).
type ByteBudget struct {
	UploadMiB   int `json:"upload_mib,omitempty"`
	DownloadMiB int `json:"download_mib,omitempty"`
	// Period is BudgetRun (the default: until the VM stops), BudgetHour or
	// BudgetDay (UTC clock hours and days). Counters live in router memory:
	// restarting the daemon starts them again.
	Period string `json:"period,omitempty"`
	// PerDestination gives every egress rule its own budget instead of one
	// for the whole VM. A wildcard rule is one destination.
	PerDestination bool `json:"per_destination,omitempty"`
}

// ByteBudget.Period values.
const (
	BudgetRun  = "run"
	BudgetHour = "hour"
	BudgetDay  = "day"
)

// Largest accepted values.
const (
	MaxBandwidthMbit = 100000
	MaxBudgetMiB     = 16 << 20 // 16 TiB
)

// MaxSecretRules bounds Network.Secrets.
const MaxSecretRules = 16

// SecretRule makes one host-held secret available to one workload, as a
// placeholder in an environment variable.
type SecretRule struct {
	// Name is the secret as `scuro secret set NAME` stored it.
	Name string `json:"name"`
	// Type optionally requires a credential kind. Omitted accepts a General or
	// API key secret; it never authorizes a new destination or delivery mode.
	Type credential.Kind `json:"type,omitempty"`
	// Env is the environment variable that holds the placeholder in the guest.
	Env string `json:"env"`
	// Hosts are the destinations the secret may be sent to (names or
	// "*.suffix"). They are inspected by the router even without a
	// read_only rule; they still need an egress rule to be reachable at all.
	// Hosts of the form NAME.scuro name another VM (which needs a route);
	// those are swapped by this VM's own agent, because the router cannot
	// read VM-to-VM traffic.
	Hosts []string `json:"hosts,omitempty"`
	// Header is the request header the placeholder travels in.
	Header string `json:"header,omitempty"`
	// Format, if set, replaces the whole header value with this text, where
	// "{secret}" stands for the real value, whenever the guest's header
	// carries the placeholder ("Bearer {secret}"). Left out, only the
	// placeholder inside the guest's own header value is replaced.
	Format string `json:"format,omitempty"`
	// Verify marks the receiving side: this VM checks the credential (a
	// server with an API key), so its environment variable Env holds the
	// real value instead of a placeholder. Hosts, Header and Format stay empty.
	Verify bool `json:"verify,omitempty"`
}

// EndToEnd values.
const (
	EndToEndRequired = "required"
	EndToEndOff      = "off_insecure"
)

// EndToEndOn reports whether this VM's VM-to-VM streams are encrypted end to
// end.
func (n Network) EndToEndOn() bool { return n.EndToEnd != EndToEndOff }

// SecureChannel values.
const (
	SecureRequired = "required"
	SecureOff      = "off_insecure"
)

// Protocol is a transport protocol. Only TCP exists in schema version 1;
// UDP (and so QUIC) is denied.
type Protocol string

const ProtoTCP Protocol = "tcp"

// EgressRule allows TCP connections to one destination. Exactly one of
// Host and CIDR is set.
type EgressRule struct {
	// Host is a DNS name, "*.suffix" to match any name strictly below
	// suffix, or AnyHost. The router resolves it itself; the guest never
	// does DNS.
	Host string `json:"host,omitempty"`
	// CIDR is a public address range, for destinations without a name.
	CIDR     string   `json:"cidr,omitempty"`
	Ports    []int    `json:"ports"`
	Protocol Protocol `json:"protocol,omitempty"` // default "tcp"
	// Access is required: AccessFull (the router splices bytes it cannot
	// read) or AccessReadOnly (the router terminates TLS for this destination
	// and lets only GET, HEAD and OPTIONS requests without a body through).
	// Only a host rule may be read_only. When a name matches a full rule and
	// a read_only rule, the full rule wins.
	Access string `json:"access"`
	// Internal opens a cidr inside the private ranges (10/8, 172.16/12,
	// 192.168/16, 100.64/10, fc00::/7), which are blocked for every workload
	// by default. It never reaches cloud metadata addresses or this host's
	// own addresses, and the host firewall must list the range too
	// (`scuro firewall allow-internal`). Only a cidr rule may set it.
	Internal bool `json:"internal,omitempty"`
}

// EgressRule.Access values.
const (
	AccessFull     = "full"
	AccessReadOnly = "read_only"
)

// AnyHost is the EgressRule.Host that matches any public name. It never
// matches an address, this host or another VM, and the router still refuses
// a name that resolves to an address in netrules.
const AnyHost = "*"

// FullInternetNote is how every program of Scuro names a policy that gives
// full access to any public name (Network.FullInternet).
const FullInternetNote = "Full Internet. This VM can send data to any site"

// FullInternet reports whether a rule gives full access to any public name,
// so that nothing limits where the VM sends data.
func (n *Network) FullInternet() bool {
	return slices.ContainsFunc(n.Egress, func(e EgressRule) bool {
		return e.Host == AnyHost && e.Access == AccessFull
	})
}

// Default and largest values of Network.InspectRequestsPerMinute.
const (
	DefaultInspectRPM = 600
	MaxInspectRPM     = 6000
)

// Route allows connecting to another workload by name.
type Route struct {
	To   string `json:"to"`
	Port int    `json:"port"`
}

// RemoteRoute lets a workload reach one port of one VM on a paired host.
type RemoteRoute struct {
	// Peer is the nickname of the paired host, as `scuro peer ls` shows it.
	Peer string `json:"peer"`
	// VM is the workload's name on that host.
	VM   string `json:"vm"`
	Port int    `json:"port"`
}

// RemoteFrom is how a listen rule's "from" names a workload on a paired host:
// "PEER/NAME", PEER being the nickname of that host on this one.
func RemoteFrom(peer, vm string) string { return peer + "/" + vm }

// SplitRemoteFrom splits a listen "from" entry of the form "PEER/NAME".
func SplitRemoteFrom(s string) (peer, vm string, ok bool) {
	peer, vm, ok = strings.Cut(s, "/")
	return peer, vm, ok && validName(peer) && validName(vm)
}

// SplitRemoteName splits the NAME.PEER a guest asks for as NAME.PEER.scuro.
func SplitRemoteName(s string) (vm, peer string, ok bool) {
	vm, peer, ok = strings.Cut(s, ".")
	return vm, peer, ok && validName(vm) && validName(peer)
}

// Listen exposes a port to named workloads.
type Listen struct {
	Port int      `json:"port"`
	From []string `json:"from"`
}

// Rate is a token bucket.
type Rate struct {
	PerSecond int `json:"per_second"`
	Burst     int `json:"burst"`
}

// Default connect rate when a policy sets none.
var DefaultConnectRate = Rate{PerSecond: 20, Burst: 40}

// ImageName is the installed image a new VM made from this policy boots:
// image.name, or the policy's own name when that is not set.
func (p *Policy) ImageName() string {
	if p.Image.Name != "" {
		return p.Image.Name
	}
	return p.Name
}
