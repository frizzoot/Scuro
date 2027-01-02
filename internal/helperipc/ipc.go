// Package helperipc is the request/response protocol between the
// unprivileged daemon and the privileged helper, over a unix socket.
//
// It reuses the proto framing (length-prefixed, size-capped, strict JSON).
// Each connection carries exactly one request and one response. The helper
// treats every field as untrusted: it re-parses the policy itself, chooses
// all paths itself, and accepts image names, never paths.
package helperipc

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"scuro/internal/buildinfo"
	"scuro/internal/credential"
	"scuro/internal/fit"
	"scuro/internal/policy"
	"scuro/internal/proto"
	"scuro/internal/tpm"
	"scuro/internal/vaultbackup"
)

// DefaultSocket is where the helper listens.
const DefaultSocket = "/run/scuro-helper/helper.sock"

// MaxFrame fits a maximum-size policy document plus JSON escaping.
const MaxFrame = 4 * 64 << 10

// Message types. Distinct from guest message types so a frame from one
// protocol can never be read as the other.
const (
	TypeRequest  proto.Type = 0x40
	TypeResponse proto.Type = 0x41
)

// Ops the helper performs. Nothing else is accepted.
const (
	OpPreflight = "preflight"
	// OpGPUs lists the graphics cards and what state each is in. It takes no
	// fields.
	OpGPUs        = "gpus"
	OpLimits      = "limits" // the host's limits and what all VMs have, in sums only
	OpStart       = "start"
	OpStartPlan   = "start-plan"
	OpStop        = "stop"
	OpList        = "list"
	OpLogs        = "logs"
	OpImages      = "images"
	OpImageVerify = "image-verify"
	// OpImageRecover reclaims only abandoned private image work (root only).
	OpImageRecover   = "image-recover"
	OpImageReconcile = "image-reconcile"
	// OpImageRemove deletes the installed image Name. The daemon refuses it
	// while a running or saved VM uses the image; the helper refuses it while
	// a running VM does.
	OpImageRemove = "image-rm"
	// OpImageSign installs a new signed manifest (Manifest, Signature) for the
	// installed image Name. The helper checks the signature against its
	// trusted keys and the manifest against the files on disk; it never sees
	// a private key.
	OpImageSign = "image-sign"
	// OpInfo (daemon only): the policy of one VM, running or saved, in the
	// form the dashboard's detail screen shows. The owner or root may ask.
	OpInfo = "info"
	// OpNetActivity (daemon only): what the running VM Name did with sites
	// outside. With ExpectedInstance, only for that boot. The owner or root
	// may ask. An older daemon refuses it (IsOldDaemon).
	OpNetActivity = "net-activity"
	// OpWatch (daemon only) keeps the connection and sends the status of the
	// running VM Name, one WatchRecord in each frame, until its boot ends. With
	// ExpectedInstance, only for that boot. The owner or root may ask. An older
	// daemon refuses it (IsOldDaemon).
	OpWatch = "watch"
	// OpSSHLogin resolves the owner login from the exact running instance.
	OpSSHLogin = "ssh-login"
	// OpNetwork (daemon only): the network rules of every VM the caller may
	// manage, running or saved, for the dashboard's Network screen.
	OpNetwork = "network"
	// OpPolicies (daemon only): the policy in force for every VM the caller
	// may manage (the running policy, or the saved one of a stopped VM).
	OpPolicies = "policies"
	// OpForward is answered by the daemon, never the helper: the rest of that
	// connection becomes a stream to a port in the VM.
	OpForward = "forward"
	// OpForwardCheck reports the outcome of a single host-to-guest port check.
	OpForwardCheck = "forward-check"
	// OpForwardBound is OpForward to one boot of the VM: ExpectedInstance
	// must name the boot that is running when the stream opens, or the daemon
	// refuses with proto.CodeInstanceChanged. A daemon that does not know it
	// refuses it, so the constraint is never ignored.
	OpForwardBound = "forward-bound"
	// OpForwardLogin is OpForwardBound for an SSH login that scuro ssh or
	// scuro cp opens without any tunnel. It goes on while the network of this one
	// VM is blocked. Only policy.LoginPorts qualify.
	OpForwardLogin = "forward-login"
	// OpExec is answered by the daemon, never the helper: the rest of that
	// connection carries exec frames (proto.ExecRequest in Exec) to the guest
	// agent of the VM called Name, when its policy has host_exec.
	OpExec = "exec"
	// OpApply is answered by the daemon, never the helper: it replaces the
	// network rules of a running VM (Policy holds the new policy text).
	OpApply = "apply"
	// OpAllowRead (daemon only) adds the exact read_only rule AllowRead
	// ("host:port") to the policy in force of the VM Name and to the policy
	// saved for its next start, each on its own, so that other differences
	// between the two stay. DryRun and ApplyBase work as for OpApply, and the
	// reply is an ApplyResult. With ExpectedInstance, only that running boot
	// is changed. An older daemon refuses it (IsOldDaemon).
	OpAllowRead = "allow-read"
	// OpAttest is answered by the daemon, never the helper: it asks the VM
	// named by Name for a TPM quote and checks it.
	OpAttest = "attest"
	// OpVaults lists the vaults the caller may use; OpVaultRemove deletes
	// the one named by Name. The daemon sets Owner (the caller's uid).
	OpVaults      = "vaults"
	OpVaultRemove = "vault-rm"
	// Vault backup streams contain the original ciphertext and age-encrypted TPM
	// state. Restore publishes only after verification and never starts a VM.
	OpVaultPlace       = "vault-place"
	OpVaultShow        = "vault-show"
	OpStorageNameCheck = "storage-name-check"
	OpVaultBackup      = "vault-backup"
	OpVaultRestore     = "vault-restore"
	// OpVaultUpgrade (CLI to daemon) plans or applies the move of the vault
	// key of the saved VM Name to its current image build and settings
	// (Policy, when set, replaces the saved policy).
	OpVaultUpgrade = "vault-upgrade"
	// OpDisks lists the disks of imported-image VMs the caller may use, or
	// with Name, looks up that one disk: absent (no row), present, or
	// present with a record that cannot be read (Unreadable). A user other
	// than root gets no row for another user's disk and for an unreadable
	// disk that the owner evidence does not name as theirs, the same as for
	// an absent one. OpDiskRemove deletes the one named by Name. The daemon
	// sets Owner.
	OpDisks      = "disks"
	OpDiskRemove = "disk-rm"
	// OpRouterIdentity (daemon to helper) returns the router's public key and
	// certificate. The helper makes the key once, when it starts, and keeps the
	// private half; OpRouterSign signs one TLS 1.3 CertificateVerify input
	// (SignMsg) with it and refuses anything else. See docs/channels.md.
	OpRouterIdentity = "router-identity"
	// Runtime records are helper-memory-only, never part of the CLI protocol.
	OpRuntimeSave = "runtime-save"
	OpRuntimeLoad = "runtime-load"
	OpRouterSign  = "router-sign"
	// OpPeerIdentity and OpPeerSign are the same for this host's peer
	// identity (docs/peers.md). Unlike the router key it is kept in a root-only
	// file and survives restarts, because paired hosts pin it. OpPeerIdentity
	// is also open to the CLI, since it carries only the public half.
	OpPeerIdentity = "peer-identity"
	OpPeerSign     = "peer-sign"
	// OpPeerPing is answered by the daemon: it connects to the paired host
	// Name over the peer link and answers with the host name it reports in Log.
	OpPeerPing   = "peer-ping"
	OpPeerStatus = "peer-status"
	// OpPeerRefresh reads the trusted peers again and closes the links of removed peers.
	// It accepts no trust data and cannot change the peer list.
	OpPeerRefresh = "peer-refresh"
	// OpPeerEndorse (daemon to helper) signs a statement, with the peer key
	// that paired hosts pin, that the running VM Name has its end-to-end key now.
	// Only the paired host Peer accepts it, for a short time.
	// OpPeerCross (daemon to helper) checks an Endorsement of a VM on the
	// paired host Name against the key pinned for it, and answers with a
	// certificate from this host's end-to-end CA that vouches for the VM there
	// (Response.Cross). The daemon and routers only carry the blobs; they hold
	// no key that could make either (docs/peers.md, cross-host end to end).
	OpPeerEndorse = "peer-endorse"
	OpPeerCross   = "peer-cross"
	// OpPeerBridge turns the connection into the server end of a peer link,
	// after one Response: what follows is the TLS handshake of a paired host,
	// carried here by `scuro peer-stdio` from an ssh login (docs/peers.md).
	// Only the CLI socket's allowed users can open it.
	OpPeerBridge = "peer-bridge"
	// OpPeerSSHKey answers with the public half of this host's restricted ssh
	// key for peers in Response.PeerSSHKey, making the key on first use.
	OpPeerSSHKey = "peer-ssh-key"
	// OpPowerdown presses the ACPI power button of the VM Name. It is how a
	// guest without the Scuro agent is asked to shut down cleanly.
	OpPowerdown = "powerdown"
	// OpConsole turns the connection into a raw byte stream to the serial
	// console of the VM Name, after one Response. The helper allows one
	// attached client per VM. Only a VM that was started with an interactive
	// console (an imported disk image) accepts it.
	OpConsole = "console"
	// OpPause and OpResume freeze and thaw a running VM's vCPUs (Name). The
	// VM keeps its memory, GPU and scratch disk; nothing is written out.
	OpPause  = "pause"
	OpResume = "resume"
	// The VM lifecycle ops below are answered by the daemon, never the helper.
	// They work on saved VMs: the policy and image of every VM the daemon
	// started, kept so a stopped VM can be started again by name.
	//
	// OpStartSaved starts the saved VM Name again (scuro start). OpStart, by
	// contrast, makes a new VM from a policy, and is also the helper op that
	// launches a VM process.
	OpStartSaved = "start-saved"
	// OpRestart stops the VM Name (cleanly unless Force) and starts it again.
	OpRestart = "restart"
	// OpClone saves a copy of the saved VM Name as NewName with the label
	// Label (Image overrides the image). It copies the definition, never
	// memory or disks.
	// ExpectedDefinition and ApplyBase bind it to the preview of OpClonePlan.
	OpClone = "clone"
	// OpClonePlan takes the fields of OpClone and saves nothing. It is an op of
	// its own because an older daemon would ignore DryRun and make the copy.
	OpClonePlan = "clone-plan"
	// OpCreate saves a new VM definition from Policy and Image without
	// starting it, labeled Label. The policy's name is the hostname, and it
	// must be free, as for OpStart.
	OpCreate = "create"
	// OpLabel sets the label of the saved VM Name to Label. The hostname,
	// the policy and any storage stay as they are, in any VM state.
	OpLabel = "label"
	// OpHostname answers with the first free hostname for Label
	// (policy.HostnameCandidate). It reserves nothing: a create or clone
	// then asks for that exact hostname, and fails if it was taken since.
	OpHostname = "hostname"
	// OpRemove forgets the stopped saved VM Name.
	OpRemove = "remove"
	// OpSecretSetTyped, OpSecretListTyped and OpSecretRemove manage host-held
	// secrets for credential swap. They are answered by the daemon, never the
	// helper. Name is the secret and Credential its typed value (set only).
	// The daemon records the caller's uid as the owner; a value is never sent
	// back.
	OpSecretSetTyped  = "secret-set-typed"
	OpSecretListTyped = "secret-ls-typed"
	OpSecretRemove    = "secret-rm"
	// OpSecretReset (root only) removes every stored secret and the sealed
	// store key, then starts a new store. It is the way out of a locked store.
	OpSecretReset = "secret-reset"
)

// MaxRuntimeRecord leaves room for base64 encoding and a live tuple in MaxFrame.
const MaxRuntimeRecord = 128 << 10

// Shutdown wait: how long a clean stop waits for the guest before forcing it
// off, in seconds.
const (
	DefaultStopTimeout = 30
	MaxStopTimeout     = 180
)

// VMInfo.State values. The helper reports running or paused; the daemon adds
// stopped for saved VMs that are not running.
const (
	StateRunning = "running"
	StatePaused  = "paused"
	StateStopped = "stopped"
)

// MaxLogLines caps how much console output one logs request returns.
const MaxLogLines = 1000

// LogPosition is a place in the console log of one boot of a VM.
type LogPosition struct {
	Instance string `json:"instance,omitempty"`
	Offset   int64  `json:"offset,omitempty"`
}

// LogFollow says what a reader of a console log does next.
type LogFollow struct {
	LogPosition      // where the next request goes on
	More        bool `json:"more,omitempty"`  // more text is there already
	Lost        bool `json:"lost,omitempty"`  // text before Log was given up (the log grew too large)
	Ended       bool `json:"ended,omitempty"` // the boot has ended and this was its last text
}

// VaultPlacement goes directly from the root CLI to the helper. A daemon
// connection has no authority to select storage paths.
type VaultPlacement struct {
	Mount  string
	Name   string
	Parent string
	Owner  int
	MiB    int
	Create bool
	DryRun bool
}

// Request is one call. Only the fields for Op may be set.
type Request struct {
	Placement *VaultPlacement `json:"placement,omitempty"`
	Runtime   []byte          `json:"runtime,omitempty"`
	// ExpectedInstance binds helper pause/resume to a live VM. Scoped daemon
	// exec/stop/remove also use it; stopped removal compares the saved
	// definition's last boot.
	ExpectedInstance string `json:"expected_instance,omitempty"`
	// ExpectedDefinition binds a daemon boot, removal or label change of a
	// saved VM to the definition the caller saved or reviewed (VMInfo.Definition). A
	// VM removed and created again under the same hostname has another.
	ExpectedDefinition string `json:"expected_definition,omitempty"`
	ExpectedVaultID    string `json:"expected_vault_id,omitempty"` // guarded vault removal or backup
	ExpectedDiskID     string `json:"expected_disk_id,omitempty"`  // guarded disk removal (DiskInfo.ID)
	ExpectedManifest   string `json:"expected_manifest,omitempty"` // guarded image removal or start (ImageInfo.Manifest)
	// KeepMinRelease (OpStart) leaves the oldest release of the image that may
	// start as it is, also when the image is newer. The VM of an image build
	// uses it: a vault of another VM may still need the older release.
	KeepMinRelease bool `json:"keep_min_release,omitempty"`
	// DryRun asks OpApply for the changes without making them.
	DryRun bool `json:"dry_run,omitempty"`
	// ApplyBase binds an OpApply to the state that a preview showed: the
	// Base of that preview (ApplyResult.Base or VMPolicy.Base). The daemon
	// refuses the apply when the VM's state or policy in force has changed
	// since. Empty: apply to whatever is in force (scuro policy apply -y).
	ApplyBase string `json:"apply_base,omitempty"`
	// SavedPolicy, on an OpApply to a running VM, is what to save for its
	// next start instead of Policy: the VM's saved policy with the same
	// change, when it holds other rules than the ones in force. It may
	// differ from the saved policy only in its network rules. SavedBase
	// binds it to that saved policy (VMPolicy.SavedBase).
	SavedPolicy string `json:"saved_policy,omitempty"`
	SavedBase   string `json:"saved_base,omitempty"`
	// AllowRead is the rule of an OpAllowRead, as host:port.
	AllowRead string `json:"allow_read,omitempty"`
	// ControlAction is daemon-only; see OpControl.
	ControlAction   string `json:"control_action,omitempty"`
	Op              string `json:"op"`
	BackupRecipient string `json:"backup_recipient,omitempty"`
	BackupIdentity  []byte `json:"backup_identity,omitempty"`
	// Preflight
	Devices []string `json:"devices,omitempty"`
	// Start: the policy document as text (the helper parses it) and the
	// name of an installed image.
	Policy string `json:"policy,omitempty"`
	Image  string `json:"image,omitempty"`
	// Start: the router's public key for the guest to pin (chansec text
	// form), or "" when this VM runs without a secure channel.
	TrustKey string `json:"trust_key,omitempty"`
	// Stop, Logs
	Name string `json:"name,omitempty"`
	// Logs: how many lines from the end (default 40, at most MaxLogLines)
	Lines int `json:"lines,omitempty"`
	// Follow asks Logs for what comes next: the text after this position. An
	// empty position, or an instance together with Lines, asks for the last
	// lines and where to go on. Logs needs Owner, 0 for a caller who may read
	// every log.
	Follow *LogPosition `json:"follow,omitempty"`
	// RecordedOwner asks Logs for the logs of a VM that is gone: Owner must be
	// the recorded owner of the log. The daemon sets it.
	RecordedOwner bool `json:"recorded_owner,omitempty"`
	// Forward: the port in the VM named by Name
	Port int `json:"port,omitempty"`
	// Exec: what to run or copy in the VM named by Name
	Exec *proto.ExecRequest `json:"exec,omitempty"`
	// Start, OpVaults, OpVaultRemove: the host user the daemon acts for
	// (0: root). The daemon sets it; vaults belong to the user that made them.
	Owner int `json:"owner,omitempty"`
	// ImageSign: the manifest.json and manifest.sig contents.
	PreserveManifest bool   `json:"preserve_manifest,omitempty"`
	Manifest         []byte `json:"manifest,omitempty"`
	Signature        []byte `json:"signature,omitempty"`

	// RouterSign: the TLS 1.3 CertificateVerify input to sign.
	SignMsg []byte `json:"sign_msg,omitempty"`

	// OpPeerEndorse: the paired host that the endorsement is for.
	Peer string `json:"peer,omitempty"`

	// OpPeerCross: the other host's endorsement of one of its VMs.
	Endorsement *Endorsement `json:"endorsement,omitempty"`

	// Fields below are for the daemon only; the helper refuses them.
	//
	// Stop, Restart: skip the clean shutdown and turn the VM off at once.
	Force bool `json:"force,omitempty"`
	// Stop, Restart: seconds to wait for a clean shutdown before forcing it
	// (0: DefaultStopTimeout, at most MaxStopTimeout).
	Timeout int `json:"timeout,omitempty"`
	// Clone: the new hostname.
	NewName string `json:"new_name,omitempty"`
	// Create, Clone, Label, Hostname: the label people see for the VM.
	Label string `json:"label,omitempty"`
	// List: include saved VMs that are stopped.
	All bool `json:"all,omitempty"`
	// List: skip per-VM guest agent health probes for internal callers that
	// only inspect inventory/state metadata.
	SkipHealth bool `json:"skip_health,omitempty"`
	// Start: forget the VM when it stops instead of saving it
	// (scuro create -start -forget-on-stop).
	Forget bool `json:"forget,omitempty"`
	// ReuseVault and ReuseDisk are an explicit decision to attach the vault
	// or the imported disk left behind by a removed definition to a new VM
	// of the same hostname. Neither replaces a saved definition, and the
	// storage must exist. RequireNewVault and Reattach are the helper-side
	// guards the daemon sets from them.
	ReuseVault      bool `json:"reuse_vault,omitempty"`
	ReuseDisk       bool `json:"reuse_disk,omitempty"`
	RequireNewVault bool `json:"require_new_vault,omitempty"`
	// Reattach (helper OpStart, OpStartPlan) names the kept storage the new
	// VM must attach: ReattachVault or ReattachDisk. The helper refuses the
	// start when it is missing, rather than making an empty one.
	Reattach string `json:"reattach,omitempty"`
	// LoginKeys are the public keys of the user starting a VM (OpStart), for
	// the account a machine whose root is its vault makes on its first start.
	LoginKeys []string `json:"login_keys,omitempty"`
	// VaultUpgrade marks an OpStart as one step of an approved vault upgrade
	// (vaultformat.UpgradeMeasure or UpgradeReseal): the guest serves the
	// step and powers off without starting its workload. For OpVaultUpgrade
	// from the CLI it is VaultUpgradePlan or VaultUpgradeApply. VaultBootPrevious
	// on OpStartSaved and OpStart selects the previous boot during a pending upgrade.
	VaultUpgrade string `json:"vault_upgrade,omitempty"`
	// UpgradeID binds approval to the measured target returned by the helper.
	UpgradeID         string `json:"upgrade_id,omitempty"`
	RecoveryKernelSHA string `json:"recovery_kernel_sha,omitempty"`
	// Credential is the typed value to store under Name.
	Credential     *credential.Record `json:"credential,omitempty"`
	SecretRevision uint64             `json:"secret_revision,omitempty"`
	// SecretCreateOnly refuses a typed set when any record already has Name.
	SecretCreateOnly bool `json:"secret_create_only,omitempty"`
}

// Reattach values: the kind of kept storage a new VM attaches.
const (
	ReattachVault = "vault"
	ReattachDisk  = "disk"
)

// StorageKept is the helper's answer to OpStorageNameCheck when a vault or an
// imported disk of an earlier VM still uses the name. The daemon words its
// refusals from it, so the CLI and the dashboard say which name and why.
const StorageKept = "a vault or imported disk of an earlier VM uses this name"

// Endorsement is a host's signed statement that its VM Name has the
// end-to-end public key Key at the time Issued (Unix seconds). Host is the
// public key of the peer identity that signed it; the checking helper compares
// it with the key pinned for the paired host before it uses it.
type Endorsement struct {
	Name   string `json:"name"`
	Key    []byte `json:"key"`
	Issued int64  `json:"issued"`
	Sig    []byte `json:"sig"`
	Host   []byte `json:"host"`
}

// VMInfo describes a running VM.
type VMInfo struct {
	ExecState string `json:"exec_state,omitempty"`
	VaultID   string `json:"vault_id,omitempty"`
	Recovery  string `json:"recovery,omitempty"`
	OwnerUID  *int   `json:"owner_uid,omitempty"` // verified by the helper at start and claim
	Instance  string `json:"instance,omitempty"`  // helper-generated identity of this live VM
	Name      string `json:"name"`
	// Label is the text people see for the VM; Name is its hostname. The
	// daemon fills it in, with the hostname for a VM that has no label or
	// whose label the caller may not see. The helper never sets it.
	Label string `json:"label,omitempty"`
	// Definition identifies the saved definition behind the row, for its
	// owner and root. The daemon fills it in.
	Definition string `json:"definition,omitempty"`
	// LastInstance is the instance of a stopped saved VM's last boot, the
	// one rm -instance and restart -instance compare. A running VM has
	// Instance instead.
	LastInstance string   `json:"last_instance,omitempty"`
	CID          uint32   `json:"cid"`
	PID          int      `json:"pid"`
	GPUs         []string `json:"gpus,omitempty"`
	// Image is the installed image the VM booted from.
	Image string `json:"image,omitempty"`
	// PreviousBoot is an explicit one-time start of the original vault boot.
	PreviousBoot bool `json:"previous_boot,omitempty"`
	// NoAgent is true for an imported disk image without the Scuro agent: it
	// has no secure channel, health report or clean-stop request, and a stop
	// presses the power button. Set by the helper.
	NoAgent bool `json:"no_agent,omitempty"`
	// Console is true when `scuro console` can attach to the VM's serial
	// console (an imported disk image). Set by the helper.
	Console bool `json:"console,omitempty"`
	// Started is when the VM started, in Unix seconds.
	Started int64 `json:"started,omitempty"`
	// HostPorts are the ports `scuro forward` and `scuro ssh` may reach. The
	// daemon fills them in from the VM's policy, for its owner and root; the
	// helper never sets them.
	HostPorts []int `json:"host_ports,omitempty"`
	// Channel is the state of the VM's link to the router: "secure",
	// "waiting" (the agent has not enrolled its key yet) or "plaintext". The
	// daemon fills it in.
	Channel            string `json:"channel,omitempty"`
	ChannelKeyExchange string `json:"channel_key_exchange,omitempty"`
	// Scratch is how the helper told the guest to use its scratch disk:
	// ScratchEncrypted, ScratchPlain, or "" for no scratch disk.
	Scratch string `json:"scratch,omitempty"`
	// TPM is "measured" when the VM has a virtual TPM and has enrolled its
	// attestation key, "waiting" before that, and "" without a TPM. The
	// daemon fills it in.
	TPM string `json:"tpm,omitempty"`
	// EndToEnd is EndToEndOn when the helper gave the VM an end-to-end
	// identity, so its VM-to-VM streams are encrypted agent to agent, and ""
	// when not.
	EndToEnd string `json:"end_to_end,omitempty"`
	// Owner is the host user that started the VM (a name, or "uid N"). The
	// daemon fills it in; "" means the daemon does not know.
	Owner string `json:"owner,omitempty"`
	// Inspect says what the router reads on this VM's internet traffic:
	// InspectReadOnly (read_only egress rules), InspectSwap (credential
	// swap), InspectBoth, or InspectOff when the policy asks for either but
	// the host runs the daemon with -no-inspect, so those destinations are
	// refused. "" means no rule needs inspection. The daemon fills it in.
	Inspect string `json:"inspect,omitempty"`
	// ChecksOff names the image checks this VM's policy switched off:
	// CheckDiskHash, CheckRollback. Empty when none is. The daemon fills it in.
	ChecksOff []string `json:"checks_off,omitempty"`
	// NetworkBlocks are the blocks of scuro control on the network of the VM
	// now: NetworkBlockHost, NetworkBlockUser, NetworkBlockVM. Empty when it is
	// not blocked. The daemon fills it in, for the VM's owner and root.
	NetworkBlocks []string `json:"network_blocks,omitempty"`
	// State is StateRunning, StatePaused, or StateStopped ("" from an older
	// helper means running).
	State string `json:"state,omitempty"`
	// Health is HealthOK, HealthStarting or HealthNoReply, or "" when
	// unknown (stopped, paused, or an image built before health reporting).
	// The daemon fills it in from a live query, together with Stats.
	Health string `json:"health,omitempty"`
	// Stats is the guest's own report; nil unless Health is HealthOK.
	Stats *VMStats `json:"stats,omitempty"`
	// Release is the release number of the signed image the VM booted from
	// (0: the image has none). Set by the helper.
	Release uint64 `json:"release,omitempty"`
	// Kernel is the version of the kernel the VM booted, "" for an imported
	// disk image. Set by the helper.
	Kernel string `json:"kernel,omitempty"`
	// Manifest is the digest of the image build that the VM booted,
	// KernelSHA256 the hash of its kernel, and Driver the GPU driver volume
	// that gpu.driver "auto" chose. scuro upgrade compares them with the
	// installed parts. Empty for an imported disk image. Set by the helper.
	Manifest     string `json:"manifest,omitempty"`
	KernelSHA256 string `json:"kernel_sha256,omitempty"`
	Driver       string `json:"driver,omitempty"`
	// Programs is the processor of the image's programs when it is not that of
	// the VM, as in ImageInfo. Set by the helper.
	Programs string `json:"programs,omitempty"`
	// Spec is the size and rule counts of the VM's policy. The daemon fills
	// it in; the helper never sets it.
	Spec *VMSpec `json:"spec,omitempty"`
}

// VMSpec is what a VM's policy gives it, as numbers.
type VMSpec struct {
	VCPUs      int `json:"vcpus"`
	MemoryMiB  int `json:"memory_mib"`
	ScratchMiB int `json:"scratch_mib,omitempty"`
	VaultMiB   int `json:"vault_mib,omitempty"`
	// Egress and Routes count the policy's rules for traffic leaving the VM
	// for the internet and for other Scuro VMs.
	Egress int `json:"egress,omitempty"`
	Routes int `json:"routes,omitempty"`
	// FullInternet says that a rule gives full access to any public site.
	FullInternet bool `json:"full_internet,omitempty"`
}

// VMInfo.Health values.
const (
	HealthOK       = "ok"
	HealthStarting = "starting" // the agent has not answered yet and the VM is young
	HealthNoReply  = "no-reply" // an old-enough VM whose agent does not answer
)

// VMStats is what a running guest reports about itself, in MiB. A total of 0
// means that disk is not present. CPUPercent is -1 when unknown.
type VMStats struct {
	ExecReady    *bool               `json:"exec_ready,omitempty"` // nil for older agents
	AgentBuild   *buildinfo.Identity `json:"agent_build,omitempty"`
	CPUPercent   int                 `json:"cpu_percent"`
	MemUsedMiB   int64               `json:"mem_used_mib"`
	MemTotalMiB  int64               `json:"mem_total_mib"`
	ScratchUsed  int64               `json:"scratch_used_mib,omitempty"`
	ScratchTotal int64               `json:"scratch_total_mib,omitempty"`
	VaultUsed    int64               `json:"vault_used_mib,omitempty"`
	VaultTotal   int64               `json:"vault_total_mib,omitempty"`
	// NetCheck is "isolated" or "leak" (the guest found a way out that does not
	// go through the router); empty when unknown.
	NetCheck string `json:"net_check,omitempty"`
}

// VMInfo.TPM values. The helper reports TPMAttached; the daemon turns it into
// TPMWaiting or TPMMeasured.
const (
	TPMAttached = "attached"
	TPMWaiting  = "waiting"
	TPMMeasured = "measured"
)

// VMInfo.Inspect values.
const (
	InspectReadOnly = "read-only"
	InspectSwap     = "swap"
	InspectBoth     = "read-only+swap"
	InspectOff      = "off"
)

// VMInfo.EndToEnd value.
const EndToEndOn = "on"

// VMInfo.ChecksOff values.
const (
	CheckDiskHash = "disk-hash"
	CheckRollback = "rollback"
)

// VMInfo.Scratch values.
const (
	ScratchEncrypted = "encrypted"
	ScratchPlain     = "plain"
)

type ImageRecovery struct {
	Path   string `json:"path"`
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

// ImageInfo describes one installed image. Error is empty when the image
// passes every check a start would make (signature, kernel hash, ownership).
type VerifiedImage struct {
	Name      string `json:"name"`
	Release   uint64 `json:"release"`
	Signer    string `json:"signer_sha256"`
	Manifest  string `json:"manifest,omitempty"`
	PublicKey string `json:"public_key,omitempty"`
}

type ImageInfo struct {
	Name string `json:"name"`
	Tier string `json:"tier,omitempty"`
	// Release is the image's signed release number (0: none, an older
	// manifest). MinRelease is the newest release this host has used; an
	// image below it is refused as a rollback.
	Release    uint64 `json:"release,omitempty"`
	MinRelease uint64 `json:"min_release,omitempty"`
	// Boot is "disk" for an imported OS disk and "" for a Scuro image.
	Boot string `json:"boot,omitempty"`
	// Owner is the host user who signed the image, when the daemon knows
	// (it fills this in; "" otherwise).
	Owner string `json:"owner,omitempty"`
	// Bytes is the size of an imported disk.
	Bytes uint64 `json:"bytes,omitempty"`
	// StoredBytes is the space that the image's files use on the host.
	StoredBytes uint64 `json:"stored_bytes,omitempty"`
	// Manifest is the digest of the installed manifest, "sha256:" and 64 hex
	// digits. It names this one build, whether or not it can start. Empty when
	// the manifest cannot be read.
	Manifest string `json:"manifest,omitempty"`
	// Publisher is the ID of the key that signed the image. Kernel and
	// KernelSHA256 are the version and hash of its kernel, and AgentSHA256 is
	// the identity of its guest agent (buildinfo.Identity.Agent). All are empty
	// for an image that cannot be verified.
	Publisher    string `json:"publisher,omitempty"`
	Kernel       string `json:"kernel,omitempty"`
	KernelSHA256 string `json:"kernel_sha256,omitempty"`
	AgentSHA256  string `json:"agent_sha256,omitempty"`
	// Programs is the processor of the image's programs when it is not that of
	// the VM, such as "arm64". The VM translates them.
	Programs string `json:"programs,omitempty"`
	// NeedsVault and NeedsScratch are from the signed manifest: the image's
	// workload cannot run without a vault or a scratch disk.
	NeedsVault   bool `json:"needs_vault,omitempty"`
	NeedsScratch bool `json:"needs_scratch,omitempty"`
	// NeedsSources are the hosts a system image installs from on its first
	// start; NeedsLogin that it serves ssh (port 22) to the host.
	NeedsSources []string `json:"needs_sources,omitempty"`
	NeedsLogin   bool     `json:"needs_login,omitempty"`
	Error        string   `json:"error,omitempty"`
}

// DiskInfo describes the own disk of a VM started from an imported image.
type DiskInfo struct {
	Name string `json:"name"`
	// ID is this one disk: a disk made later under the same name has
	// another. Empty for a disk made before disks had an ID.
	ID        string `json:"id,omitempty"`
	Image     string `json:"image"`
	Bytes     uint64 `json:"bytes"`
	OwnerUID  int    `json:"owner_uid"`
	InUse     bool   `json:"in_use"`
	Ephemeral bool   `json:"ephemeral,omitempty"`
	Created   int64  `json:"created,omitempty"`
	// Unreadable: the disk's directory exists but its record cannot be read,
	// so the disk may still hold data. Only Name is set.
	Unreadable bool `json:"unreadable,omitempty"`
}

// Response answers a Request. Error is empty on success.
type Response struct {
	VerifiedImage *VerifiedImage        `json:"verified_image,omitempty"`
	Runtime       []byte                `json:"runtime,omitempty"`
	RuntimeTrust  string                `json:"runtime_trust,omitempty"`
	ImageRecovery []ImageRecovery       `json:"image_recovery,omitempty"`
	Build         *buildinfo.Identity   `json:"build,omitempty"`
	Builds        []buildinfo.Component `json:"builds,omitempty"`
	Control       *ControlStatus        `json:"control,omitempty"`
	Error         string                `json:"error,omitempty"`
	// ImageSignUnchanged goes with the Error of a refused OpImageSign, from
	// the helper to the daemon only: nothing was written. Without it, a part
	// of the new signature may be in place.
	ImageSignUnchanged bool `json:"image_sign_unchanged,omitempty"`
	// ImageKept answers OpImageRemove: a private copy of the removed build
	// stays, because an encrypted vault needs it.
	ImageKept bool     `json:"image_kept,omitempty"`
	Problems  []string `json:"problems,omitempty"` // preflight findings
	VMs       []VMInfo `json:"vms,omitempty"`
	// Hostname answers OpHostname.
	Hostname string `json:"hostname,omitempty"`
	Log      string `json:"log,omitempty"` // console text, made safe to print
	// Follow answers Logs with Follow set.
	Follow *LogFollow   `json:"follow,omitempty"`
	Images []ImageInfo  `json:"images,omitempty"`
	Attest *Attestation `json:"attest,omitempty"`
	// RouterIdentity answers OpRouterIdentity; Signature answers OpRouterSign.
	RouterIdentity *RouterIdentity `json:"router_identity,omitempty"`
	// PeerIdentity answers OpPeerIdentity; Signature answers OpPeerSign.
	PeerIdentity *RouterIdentity `json:"peer_identity,omitempty"`
	PeerSSHKey   string          `json:"peer_ssh_key,omitempty"`
	// Endorsement answers OpPeerEndorse; Cross answers OpPeerCross.
	Endorsement  *Endorsement      `json:"endorsement,omitempty"`
	Cross        []byte            `json:"cross,omitempty"`
	Signature    []byte            `json:"signature,omitempty"`
	Vaults       []VaultInfo       `json:"vaults,omitempty"`
	Disks        []DiskInfo        `json:"disks,omitempty"`
	TypedSecrets []TypedSecretInfo `json:"typed_secrets,omitempty"`
	// SecretsLocked answers OpSecretListTyped and says that the secret store
	// is sealed and could not be opened (also when it holds no secrets yet).
	SecretsLocked bool `json:"secrets_locked,omitempty"`
	// Unread answers OpList with All, and OpSecretListTyped. It names the saved
	// VMs or secrets of the caller that exist but cannot be used, so that no one
	// takes them for lost.
	Unread []Unread `json:"unread,omitempty"`
	// SecretsReset answers OpSecretReset.
	SecretsReset *SecretsReset `json:"secrets_reset,omitempty"`
	Info         *VMDetail     `json:"info,omitempty"`
	Net          []VMNet       `json:"net,omitempty"`
	NetActivity  *NetActivity  `json:"net_activity,omitempty"` // OpNetActivity only
	Limits       *HostLimits   `json:"limits,omitempty"`       // OpLimits only
	Policies     []VMPolicy    `json:"policies,omitempty"`
	// PolicyGeneration names the state of every policy the caller may
	// manage, live and saved, when OpPolicies was answered. Reads of
	// several VMs with the same generation saw one state.
	PolicyGeneration string     `json:"policy_generation,omitempty"`
	Cards            []GPUCard  `json:"cards,omitempty"`
	ExecCode         string     `json:"exec_code,omitempty"`    // ExecCheck only
	ForwardCode      string     `json:"forward_code,omitempty"` // OpForwardCheck only
	StartPlan        *StartPlan `json:"start_plan,omitempty"`
	ClonePlan        *ClonePlan `json:"clone_plan,omitempty"` // OpClonePlan only
	// Apply answers OpApply with the typed result; Log keeps the same
	// outcome in words for the CLI.
	Apply *ApplyResult `json:"apply,omitempty"`
}

// Unread is a saved VM or a secret whose file this version cannot use.
type Unread struct {
	Name    string `json:"name"`
	Problem string `json:"problem"` // a sentence that names it, without the final period
}

// ClonePlan is what a clone would save. Memory, vault and disk are never copied.
type ClonePlan struct {
	Source           string `json:"source"`
	SourceDefinition string `json:"source_definition"`
	Name             string `json:"name"` // the hostname of the copy
	Label            string `json:"label"`
	Image            string `json:"image"`
	Policy           string `json:"policy"` // the whole policy of the copy, as text
	// LoginKeys counts the public SSH keys that the copy accepts, because the
	// source does.
	LoginKeys int `json:"login_keys"`
	// RulesDiffer: the source runs with other rules than its saved ones. The
	// copy gets the saved ones.
	RulesDiffer bool `json:"rules_differ"`
	// Base names all of this. Send it back as Request.ApplyBase.
	Base string `json:"base"`
}

// HostLimits answers OpLimits. A limit of 0 means that there is none. The sums
// count what the policies of all running and paused VMs give to their guests.
type HostLimits struct {
	VCPULimit          int `json:"vcpu_limit"`
	MemoryMiBLimit     int `json:"memory_mib_limit"`
	VCPUsAllocated     int `json:"vcpus_allocated"`
	MemoryMiBAllocated int `json:"memory_mib_allocated"`
	VMs                int `json:"vms"`
}

// StartPlan describes the capacity and boot inputs for a proposed start.
type StartPlan struct {
	Name             string         `json:"name"`
	Image            string         `json:"image"`
	Release          uint64         `json:"release,omitempty"`
	Kernel           string         `json:"kernel,omitempty"`
	KernelSHA256     string         `json:"kernel_sha256,omitempty"`
	Programs         string         `json:"programs,omitempty"` // as in ImageInfo
	DriverVolume     string         `json:"driver_volume,omitempty"`
	ImportedDiskSize uint64         `json:"imported_disk_size_bytes,omitempty"`
	VaultMiB         int            `json:"vault_mib"`
	ExistingVaultMiB int            `json:"existing_vault_mib"`
	Capacity         fit.Assessment `json:"capacity"`
}

// ApplyResult is the outcome of OpApply.
type ApplyResult struct {
	// RequiresStop means the requested change was refused while the VM ran.
	RequiresStop bool `json:"requires_stop,omitempty"`
	// Live: the rules changed in a running VM. False: only the saved
	// definition of a stopped VM changed (it takes effect at its next start).
	Live bool `json:"live,omitempty"`
	// Changes lists what changed ("+ egress to a:443", "- ...", "~ ...").
	// Empty: the policy was already in force (or already saved).
	Changes []string `json:"changes,omitempty"`
	// Closed is how many open connections the new rules ended.
	Closed int `json:"closed,omitempty"`
	// Hash is the hash of the policy now in force (live) or saved (stopped).
	Hash string `json:"hash,omitempty"`
	// SaveFailed: the rules are live but could not be saved for the next
	// start, so a restart would bring back the old ones. Also set when the
	// saved definition with this hostname has another owner: it is kept.
	SaveFailed bool `json:"save_failed,omitempty"`
	// SavedDiffers, in a preview of a running VM: applying changes the
	// policy saved for its next start, even when the live rules do not
	// change (after a SaveFailed, for one).
	SavedDiffers bool `json:"saved_differs,omitempty"`
	// SavedChanges of a running VM: how the apply changes the policy saved
	// for its next start, or, after the apply, what it changed there. Empty
	// after a save that failed. SavedOnlyRemoves, in a preview: the daemon established that this saved change takes access away and
	// adds none. OnlyRemoves is false unless the saved change only removes
	// too, so a live restriction never saves a grant unasked.
	SavedChanges     []string `json:"saved_changes,omitempty"`
	SavedOnlyRemoves bool     `json:"saved_only_removes,omitempty"`
	// LiveOnly, for a running VM: the change cannot be saved, or was not saved,
	// for the next start, because this owner has no saved definition with the
	// hostname. An older daemon does not say so before the apply.
	LiveOnly bool `json:"live_only,omitempty"`
	// OnlyRemoves: the daemon established that the change takes access away
	// and adds none. False whenever it cannot tell, so a client asks.
	OnlyRemoves bool `json:"only_removes,omitempty"`
	// Base names the VM state the result was computed against: running or
	// stopped, the instance, and the policy in force. Send it back as
	// Request.ApplyBase to apply exactly what was previewed.
	Base string `json:"base,omitempty"`
}

// GPUCard states.
const (
	CardFree        = "free"        // bound to vfio-pci, no VM has it: ready for the next VM
	CardHeld        = "held"        // a running VM has it
	CardDirty       = "dirty"       // free, but its memory may hold a VM's data: the next VM wipes it first
	CardQuarantined = "quarantined" // a VM ended but the card could not be reset: kept back from every user
	CardHost        = "host"        // a host driver has it (desktop or compute): run `scuro gpu take` to hand it to VMs
	CardUnbound     = "unbound"     // no driver is attached; the VM can bind it at start if preflight passes
	CardUnsupported = "unsupported" // VMs cannot use this card: not an NVIDIA card, or too old (gpu.Needs)
)

// GPUCard is one graphics card and what the helper knows about it.
type GPUCard struct {
	HoldReason string `json:"hold_reason,omitempty"`
	Addr       string `json:"addr"`
	ID         string `json:"id"` // vendor:device, like 10de:2484
	Group      int    `json:"group"`
	Driver     string `json:"driver,omitempty"`
	State      string `json:"state"`
	// Holder names the VM that has the card (CardHeld) or had it (CardQuarantined).
	Holder string `json:"holder,omitempty"`
	// Displays are the outputs that have a monitor attached (such as "DP-1"),
	// as far as the card's driver reports. Taking the card for a VM turns
	// these monitors off.
	Displays []string `json:"displays,omitempty"`
	// Others are the card's companion functions in its IOMMU group (for
	// example its HDMI audio), which go to a VM together with it.
	Others []string `json:"others,omitempty"`
	// Problems are the preflight findings for passing this card through;
	// empty means it can be attempted.
	Problems []string `json:"problems,omitempty"`
}

// VMPolicy is the policy in force for one VM, as the JSON document it would be
// started with. It holds secret names, never values.
type VMPolicy struct {
	Name    string `json:"name"`
	Running bool   `json:"running"`
	Text    string `json:"text"`
	// Base binds an apply to this policy in force (Request.ApplyBase).
	Base string `json:"base,omitempty"`
	// SavedDiffers: the VM runs with other rules than its saved policy,
	// because a live change was not saved. Its next start would bring the
	// saved rules back. Applying the policy in force again saves it.
	SavedDiffers bool `json:"saved_differs,omitempty"`
	// SavedText and SavedBase are the saved policy of a running VM whose
	// saved rules differ, so a change can be made to that copy too
	// (Request.SavedPolicy and SavedBase).
	SavedText string `json:"saved_text,omitempty"`
	SavedBase string `json:"saved_base,omitempty"`
}

// VMNet is what one VM's policy says about who it may talk to, for the
// Network screen. The screen joins these (a route works only if both sides
// agree).
type VMNet struct {
	Name    string `json:"name"`
	Running bool   `json:"running"`
	Owner   string `json:"owner,omitempty"`
	// E2E: end-to-end encryption between VMs is on (a route needs both ends
	// to agree).
	E2E    bool        `json:"e2e"`
	Routes []NetRoute  `json:"routes,omitempty"`
	Remote []NetRemote `json:"remote,omitempty"`
	Listen []NetListen `json:"listen,omitempty"`
	// HostPorts are the ports on this machine the VM may reach (host_services).
	HostPorts []int `json:"host_ports,omitempty"`
	// Internal are the private ranges its egress rules open.
	Internal []string `json:"internal,omitempty"`
	// FullInternet says that a rule gives full access to any public site.
	FullInternet bool `json:"full_internet,omitempty"`
}

// NetRoute is a connection the VM may make to another VM.
type NetRoute struct {
	To   string `json:"to"`
	Port int    `json:"port"`
}

// NetRemote describes an outgoing permission, not remote availability.
type NetRemote struct {
	Peer string `json:"peer"`
	VM   string `json:"vm"`
	Port int    `json:"port"`
}

// NetListen is a port the VM serves, and who may connect ("host" is the
// machine itself, through a forward).
type NetListen struct {
	Port int      `json:"port"`
	From []string `json:"from"`
}

// SecretInVM stands for the hosts in VMDetail.Secrets when the VM itself holds the
// value, to check what others send it (verify in the policy).
const SecretInVM = "this VM"

// VMDetail is a VM's policy boiled down for display. It carries no secret
// values: credential-swap rules show the secret's name and where it may go.
// Settings are words: "default", "required" or "off" (insecure opt-out).
type VMDetail struct {
	// Label is the VM's label, or its hostname when it has none. The
	// daemon fills it in.
	Label           string      `json:"label,omitempty"`
	SavedPolicyHash string      `json:"saved_policy_hash,omitempty"`
	SavedChanges    []string    `json:"saved_changes,omitempty"`
	LastStream      *DeniedInfo `json:"last_stream,omitempty"`
	// Live: the policy of the running VM (including live rule changes); false
	// means the saved one of a VM that is not running.
	Live       bool `json:"live"`
	VCPUs      int  `json:"vcpus"`
	MemoryMiB  int  `json:"memory_mib"`
	ScratchMiB int  `json:"scratch_mib,omitempty"`
	VaultMiB   int  `json:"vault_mib,omitempty"`
	// Disk is the policy's boot.disk for an imported disk image: "" keeps
	// the VM's own disk between runs, "ephemeral" uses a fresh copy.
	Disk       string   `json:"disk,omitempty"`
	MaxPIDs    int      `json:"max_pids,omitempty"`
	Tier       string   `json:"tier,omitempty"`
	GPUMode    string   `json:"gpu_mode,omitempty"`
	GPUDevices []string `json:"gpu_devices,omitempty"`
	Volumes    []string `json:"volumes,omitempty"` // "name -> /mount"
	Egress     []string `json:"egress,omitempty"`  // "host ports [read-only]"
	Routes     []string `json:"routes,omitempty"`  // "to:port"
	Listen     []string `json:"listen,omitempty"`  // "port from a,b"
	Secrets    []string `json:"secrets,omitempty"` // "NAME -> hosts via Header[, sent by the guest agent]", or "NAME -> this VM, real value in ENV"
	// FullInternet says that a rule gives full access to any public site.
	FullInternet bool   `json:"full_internet,omitempty"`
	HostExec     bool   `json:"host_exec,omitempty"` // the host may run commands and copy files (network.host_exec)
	ConnRate     string `json:"conn_rate,omitempty"`
	InspectRPM   int    `json:"inspect_rpm,omitempty"`
	// Budget is the byte budget in force and what is counted so far, one row
	// per counter ("Upload 12 of 100 MiB"); BudgetState is "ok", "near",
	// "spent" or "unknown" after recovery; BudgetResets says when counting
	// starts over. Only for a running VM with a byte_budget.
	Budget       []string `json:"budget,omitempty"`
	BudgetState  string   `json:"budget_state,omitempty"`
	BudgetResets string   `json:"budget_resets,omitempty"`
	// Denied is the router's short memory of recent refusals, newest first.
	// A convenience that a router restart drops, not a log.
	Denied []DeniedInfo `json:"denied,omitempty"`
	// Policy settings that can be opted out of.
	SecureChannel string `json:"secure_channel"`
	EndToEnd      string `json:"end_to_end"`
	ScratchEnc    string `json:"scratch_encryption"`
	VaultSeal     string `json:"vault_seal"`
	BootTPM       string `json:"boot_tpm"`
	VRAMWipe      string `json:"vram_wipe"`
	Rollback      string `json:"rollback"`
	// PolicyHash names the policy shown (policy.Policy.Hash).
	PolicyHash string `json:"policy_hash,omitempty"`
}

// DeniedInfo is one recent refusal. Dest is text the guest chose.
type DeniedInfo struct {
	Code   string `json:"code,omitempty"`
	Kind   string `json:"kind,omitempty"`
	At     int64  `json:"at"` // Unix seconds
	Dest   string `json:"dest"`
	Reason string `json:"reason"`
}

// NetActivity is what one boot of a VM did with sites outside, since the VM or
// the daemon started. The names are text the guest chose.
type NetActivity struct {
	Instance string `json:"instance"`
	// Epoch names this observation. Seq grows by one with each event of it, so
	// a row with a LastSeq above an earlier Seq is news. Under another Epoch
	// the numbers start again and cannot be compared.
	Epoch   string            `json:"epoch"`
	Seq     uint64            `json:"seq"`
	Since   time.Time         `json:"since"`
	Dropped uint64            `json:"dropped"` // rows removed to make room
	Events  NetActivityEvents `json:"vm_events"`
	Entries []NetActivityRow  `json:"entries"` // newest first
}

// NetActivityEvents counts connections refused before their destination
// mattered.
type NetActivityEvents struct {
	TooManyStreams uint64 `json:"too_many_streams"`
	RateLimited    uint64 `json:"rate_limited"`
	Malformed      uint64 `json:"malformed"`
}

// NetActivityRow is one destination with one result. Host is "" when the guest
// gave no valid name. docs/running-vms.md lists each Kind and Code.
type NetActivityRow struct {
	Host      string    `json:"host"`
	Port      int       `json:"port"`
	Kind      string    `json:"kind"`
	Code      string    `json:"code"`
	Count     uint64    `json:"count"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	LastSeq   uint64    `json:"last_seq"`
	// CanAllowRead: no rule has this site, and OpAllowRead can add one for it
	// now. The apply checks everything again.
	CanAllowRead bool `json:"can_allow_read"`
}

// SecretInfo describes one stored secret. It never carries the value.
type SecretInfo struct {
	Name     string `json:"name"`
	OwnerUID int    `json:"owner_uid"`
	Bytes    int    `json:"bytes"`
	Set      int64  `json:"set"` // Unix seconds
	// Sealed: the file on disk is encrypted with a key sealed to the host's
	// TPM; false means a plain 0600 file.
	Sealed bool `json:"sealed,omitempty"`
	// Locked: the store key could not be opened on this boot, so the secret
	// cannot be read, used or replaced until the store is reset.
	Locked bool `json:"locked,omitempty"`
	// UsedBy names the VMs (running or saved) of the secret's owner whose
	// policy has a network.secrets rule for it.
	UsedBy []string `json:"used_by,omitempty"`
}

// SecretsReset says what OpSecretReset did: how many secrets it removed, and
// whether the new store is sealed to the host's TPM.
type SecretsReset struct {
	Removed int  `json:"removed"`
	Sealed  bool `json:"sealed"`
}

// TypedSecretInfo is one OpSecretListTyped row. No credential payload is exposed.
type TypedSecretInfo struct {
	SecretInfo
	Type     credential.Kind `json:"type"`
	Schema   int             `json:"schema"`
	Revision uint64          `json:"revision"`
	Fields   []string        `json:"fields"`
}

// VaultInfo describes one vault (a VM's persistent disk).
type VaultInfo struct {
	Path     string            `json:"path,omitempty"`
	ID       string            `json:"id,omitempty"`
	Name     string            `json:"name"`
	MiB      int               `json:"mib"`
	Mode     string            `json:"mode"` // VaultSealed or VaultPlain
	OwnerUID int               `json:"owner_uid"`
	InUse    bool              `json:"in_use"` // attached to a running VM; does not prove unlock
	Error    string            `json:"error,omitempty"`
	Busy     bool              `json:"busy,omitempty"`
	Boot     *vaultbackup.Boot `json:"boot,omitempty"`
	// Empty: no VM has set this sealed vault up yet, for example because its
	// first start failed. It has no key, so any boot can use it. Boot is only
	// the last one that tried. Not known while a VM uses the vault.
	Empty bool `json:"empty,omitempty"`
	// Upgrade is "" or the state of an approved move of the key to another
	// boot; UpgradeChanges says how that boot differs; UpgradeError why the
	// last step failed. Filled by OpVaultShow.
	Upgrade        string   `json:"upgrade,omitempty"`
	UpgradeChanges []string `json:"upgrade_changes,omitempty"`
	UpgradeError   string   `json:"upgrade_error,omitempty"`
	UpgradeID      string   `json:"upgrade_id,omitempty"`
	// UpgradeBoot is the boot that a planned or ready upgrade moves to.
	UpgradeBoot *vaultbackup.Boot `json:"upgrade_boot,omitempty"`
	UsedMiB     int64             `json:"used_mib,omitempty"`
	TotalMiB    int64             `json:"total_mib,omitempty"`
}

// Request.VaultUpgrade values for OpVaultUpgrade.
const (
	VaultUpgradePlan  = "plan"
	VaultUpgradeApply = "apply"
	VaultRecoverBoot  = "recover-boot"
	VaultBootPrevious = "previous"
)

// VaultInfo.Upgrade values.
const (
	VaultUpgradePlanned = "planned" // the new boot was measured
	VaultUpgradeReady   = "ready"   // the key is sealed to the new boot too
)

// VaultInfo.Mode values.
const (
	VaultSealed = "sealed"
	VaultPlain  = "plain"
)

// RouterIdentity is the public part of the router's key, held by the helper.
type RouterIdentity struct {
	Public []byte `json:"public"` // ML-DSA-65 public key
	Cert   []byte `json:"cert"`   // self-signed certificate (DER) that carries it
}

// Attestation is the daemon's check of a VM's TPM quote.
type Attestation struct {
	ChannelKeyExchange string `json:"channel_key_exchange,omitempty"`
	// Verified: the quote is fresh, signed by the attestation key the VM
	// enrolled before its workload started, and the PCR matches Events.
	Verified bool        `json:"verified"`
	Problem  string      `json:"problem,omitempty"` // why not, when not Verified
	Events   []tpm.Event `json:"events,omitempty"`
	PCR      string      `json:"pcr,omitempty"` // hex, the value the events replay to
	// Instance is the boot that made the quote. The daemon fills it in.
	Instance string `json:"instance,omitempty"`
	// Image, Manifest and KernelSHA256 are the image build and the kernel that
	// the host started this boot with, as in VMInfo. KernelKind is "" when the
	// kernel comes with the image, else the kind that the policy selects
	// (boot.kernel). The daemon fills them in. They are not part of the quote.
	Image        string `json:"image,omitempty"`
	Manifest     string `json:"manifest,omitempty"`
	KernelSHA256 string `json:"kernel_sha256,omitempty"`
	KernelKind   string `json:"kernel_kind,omitempty"`
	// Policy is the hash of the policy the router holds for the VM now
	// (policy.Policy.Hash). The daemon fills it in; it is a name for the rules,
	// not part of the quote.
	Policy string `json:"policy,omitempty"`
}

// Open sends req and, if the answer is not an error, returns the connection
// with the reply read: what follows on it is the stream the op sets up. The
// caller closes it.
func Open(socket string, req Request, timeout time.Duration) (net.Conn, *Response, error) {
	c, err := net.DialTimeout("unix", socket, timeout)
	if err != nil {
		return nil, nil, err
	}
	c.SetDeadline(time.Now().Add(timeout))
	var resp Response
	if err := proto.WriteMax(c, TypeRequest, req, MaxFrame); err != nil {
		c.Close()
		return nil, nil, err
	}
	if err := proto.ReadMax(c, TypeResponse, &resp, MaxFrame); err != nil {
		c.Close()
		return nil, nil, err
	}
	if resp.Error != "" {
		c.Close()
		return nil, nil, errors.New(resp.Error)
	}
	c.SetDeadline(time.Time{})
	return c, &resp, nil
}

// Call sends one request to the helper and waits for the answer.
func Call(socket string, req Request, timeout time.Duration) (*Response, error) {
	c, err := net.DialTimeout("unix", socket, timeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	if err := proto.WriteMax(c, TypeRequest, req, MaxFrame); err != nil {
		return nil, err
	}
	var resp Response
	if err := proto.ReadMax(c, TypeResponse, &resp, MaxFrame); err != nil {
		return nil, err
	}
	return &resp, nil
}

// ValidImageName says whether s can name an installed image or workload: 1-64
// characters of a-z, 0-9, '-' and '_', and '.' after the first. It can never
// carry a path separator or start with a dot. Every part of Scuro that takes an
// image name uses this one rule.
func ValidImageName(s string) bool { return policy.ValidImageName(s) }

// components are the internal packages whose errors begin with their own name
// ("helper: ...", "vault backup: ..."). The name tells a developer where an
// error came from; for the user it is noise in front of the actual message.
var components = []string{"vault backup metadata", "vault backup", "helper", "vault", "tpm", "vm", "workload", "sandbox", "gpu", "qmp", "daemon", "router"}

// PlainError removes any leading component names from an error message for
// display. A message that is only a component name and a colon is left alone.
func PlainError(msg string) string {
	for again := true; again; {
		again = false
		for _, c := range components {
			if rest, ok := strings.CutPrefix(msg, c+": "); ok && strings.TrimSpace(rest) != "" {
				msg, again = rest, true
				break
			}
		}
	}
	return msg
}

// IsOldDaemon reports that msg, the error of a reply to op, comes from a daemon
// that does not have op yet. One without it refuses the instance first.
func IsOldDaemon(op, msg string) bool {
	msg = PlainError(msg)
	return msg == fmt.Sprintf("unknown op %q", op) || msg == "unexpected control fields"
}
