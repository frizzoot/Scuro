package helperipc

import "time"

// WatchRecord is one record of OpWatch: the status of one boot of a VM, for a
// program that shows it while it changes. The first record is a snapshot with
// every part. After that an update has only the parts that changed, and each
// part in it is complete, so it takes the place of the earlier one and nothing
// is lost when a slow reader gets fewer records. A heartbeat has no parts and
// says that nothing changed. The last record is the end. A connection that
// closes without one was lost, and says nothing about the VM.
type WatchRecord struct {
	Record   string    `json:"record"` // WatchSnapshot, WatchUpdate, WatchHeartbeat or WatchEnded
	Seq      uint64    `json:"seq"`    // one more with each record of this stream
	At       time.Time `json:"at"`
	Name     string    `json:"name"`
	Instance string    `json:"instance"` // the boot. A stream never goes on with another one

	VM        *WatchVM        `json:"vm,omitempty"`
	Resources *WatchResources `json:"resources,omitempty"`
	Network   *WatchNetwork   `json:"network,omitempty"`
	Budget    *WatchBudget    `json:"budget,omitempty"`
	Controls  *WatchControls  `json:"controls,omitempty"`
	End       *WatchEnd       `json:"end,omitempty"`
}

// WatchRecord.Record values.
const (
	WatchSnapshot  = "snapshot"
	WatchUpdate    = "update"
	WatchHeartbeat = "heartbeat"
	WatchEnded     = "end"
)

// WatchHeartbeatEvery is the longest time between two records of a stream that
// works. A reader that waits much longer has lost it.
const WatchHeartbeatEvery = 5 * time.Second

// NoWatchText is the end of the refusal of OpWatch for a VM that does not run.
// The one for a boot that has ended has OtherBootText before the instance.
const (
	NoWatchText   = " is not running. Only a running VM has a status stream"
	OtherBootText = " has restarted or was replaced since instance "
)

// WatchVM is the state of the VM.
type WatchVM struct {
	Label string `json:"label"`
	// State is a VMInfo.State, StateStopping while this host stops the VM, or
	// StateUnavailable when the helper does not answer. Reason says why then.
	State     string    `json:"state"`
	Reason    string    `json:"reason,omitempty"`
	Health    string    `json:"health,omitempty"`     // as in VMInfo
	ExecState string    `json:"exec_state,omitempty"` // as in VMInfo
	Started   time.Time `json:"started"`
}

// More states of a watched VM.
const (
	StateStopping    = "stopping"
	StateUnavailable = "unavailable"
)

// WatchResources is what the VM has (Allocated, from its policy) and what its
// guest says that it uses. Used is nil, with the Reason, when there is no
// answer of the guest for this moment.
type WatchResources struct {
	Allocated WatchAllocated `json:"allocated"`
	Used      *WatchUsed     `json:"used"`
	Reason    string         `json:"reason,omitempty"` // one of the values below
}

// WatchResources.Reason values.
const (
	WatchNoAgent  = "no_agent" // an imported disk image without the guest agent
	WatchPaused   = "paused"
	WatchStopping = "stopping"
	WatchStarting = "starting"
	WatchNoReply  = "no_reply"
	WatchWaiting  = "waiting" // the first answer is not there yet
)

// WatchAllocated is what the policy gives to the VM.
type WatchAllocated struct {
	VCPUs      int `json:"vcpus"`
	MemoryMiB  int `json:"memory_mib"`
	ScratchMiB int `json:"scratch_mib"`
	VaultMiB   int `json:"vault_mib"`
}

// WatchUsed is one answer of the guest. CPUPercent is the share of the time of
// all vCPUs together, 0 to 100, since the answer before, over at least one
// second. It is nil when unknown. A total of 0 means that the disk is not there.
type WatchUsed struct {
	SampledAt       time.Time `json:"sampled_at"`
	IntervalMS      int64     `json:"interval_ms"` // since the sample before in this stream, 0 for the first
	CPUPercent      *int      `json:"cpu_percent"`
	MemoryMiB       int64     `json:"memory_mib"`
	MemoryTotalMiB  int64     `json:"memory_total_mib"`
	ScratchMiB      int64     `json:"scratch_mib"`
	ScratchTotalMiB int64     `json:"scratch_total_mib"`
	VaultMiB        int64     `json:"vault_mib"`
	VaultTotalMiB   int64     `json:"vault_total_mib"`
}

// WatchNetwork is what the VM did with other places, from the memory of the
// router. NetActivity has the sites outside, one row for each destination with
// each result.
type WatchNetwork struct {
	NetActivity
	// Destinations counts the rows that there were, with the dropped ones, and
	// Repeats the further attempts that only raised the count of a row.
	Destinations uint64 `json:"destinations"`
	Repeats      uint64 `json:"repeats"`
	// Refused are the last refusals, newest first, also those of routes to
	// other VMs, paired hosts and host services. Kind tells them apart.
	Refused []DeniedInfo `json:"refused"`
}

// WatchBudget is the byte budget of the policy in force and its use in this
// period.
type WatchBudget struct {
	Limited        bool           `json:"limited"`         // false: the policy has no byte budget
	State          string         `json:"state,omitempty"` // as in VMDetail.BudgetState
	Period         string         `json:"period,omitempty"`
	ResetsAt       *time.Time     `json:"resets_at,omitempty"` // missing: only a new start begins again
	PerDestination bool           `json:"per_destination,omitempty"`
	Counters       []WatchCounter `json:"counters"`       // the largest use first
	More           int            `json:"more,omitempty"` // destinations that are not in Counters
}

// ResetText says when the counters begin again: "15:04 UTC", "Midnight UTC" or
// "VM start".
func (b *WatchBudget) ResetText() string {
	switch {
	case b.ResetsAt == nil:
		return "VM start"
	case b.ResetsAt.UTC().Format("15:04") == "00:00":
		return "Midnight UTC"
	}
	return b.ResetsAt.UTC().Format("15:04") + " UTC"
}

// WatchCounter is the use of one budget in one direction. UsedBytes is nil when
// Scuro does not know it, which is never the same as zero: after a restart of
// the service the limited traffic stays blocked until the budget begins again.
type WatchCounter struct {
	Scope      string  `json:"scope"`     // "vm", or the rule: "host:NAME" or "cidr:RANGE"
	Direction  string  `json:"direction"` // "upload" or "download"
	UsedBytes  *uint64 `json:"used_bytes"`
	LimitBytes uint64  `json:"limit_bytes"`
}

// WatchControls is what holds the VM and what the reader of the stream can ask
// for now. Each request still has its own checks.
type WatchControls struct {
	NetworkBlocks []string `json:"network_blocks"` // as in VMInfo
	// Actions are "stop", "pause", "resume", "network_block" and
	// "network_restore".
	Actions []string `json:"actions"`
	// PolicyHash names the policy in force and SavedPolicyHash the one for the
	// next start, which is missing when nothing is saved.
	PolicyHash      string `json:"policy_hash"`
	SavedPolicyHash string `json:"saved_policy_hash,omitempty"`
}

// WatchEnd says why a stream ended.
type WatchEnd struct {
	Reason string `json:"reason"` // WatchStopped or WatchReplaced
	// Instance is the boot that has the name now, when there is one.
	Instance string `json:"instance,omitempty"`
}

// WatchEnd.Reason values.
const (
	WatchStopped  = "stopped"
	WatchReplaced = "replaced" // another boot has the name now
)
