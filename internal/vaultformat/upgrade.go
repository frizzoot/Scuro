package vaultformat

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"

	"scuro/internal/strictjson"
)

// Vault event names (extended into PCR, in this order).
const (
	EventCmdline  = "vault-cmdline"
	EventAgent    = "vault-agent-sha256"
	EventWorkload = "vault-workload-sha256"
)

// Event is one measurement; the same shape as tpm.Event, which this package
// cannot import.
type Event struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Events are what a vault key is sealed to.
func Events(cmdline, agentSum, workloadSum string) []Event {
	return []Event{
		{Name: EventCmdline, Value: StableCmdline(cmdline)},
		{Name: EventAgent, Value: agentSum},
		{Name: EventWorkload, Value: workloadSum},
	}
}

// An approved upgrade moves a vault's key from the boot it is sealed to, to
// another boot, without the key leaving the guest. The helper attaches a
// small disk (found by UpgradeSerial) that tells the guest agent what to do,
// and the agent writes its answer back to it. The disk is not on the kernel
// command line, so it does not change what the vault is sealed to. A guest
// that sees this disk never starts its workload.
const (
	UpgradeSerial   = "scuro-upgrade"
	UpgradeDiskSize = 64 << 10

	// UpgradeMeasure: report the vault measurements of this boot, then power
	// off. Run on the boot the key is to move to.
	UpgradeMeasure = "measure"
	// UpgradeReseal: open the vault key, seal it also to Target, keep that
	// second blob in the header beside the first, then power off. Run on
	// the boot the key is sealed to now.
	UpgradeReseal = "reseal"
)

// Upgrade is the content of the upgrade disk: JSON, padded with zeros.
type Upgrade struct {
	Mode   string  `json:"mode"`
	Target string  `json:"target,omitempty"` // reseal: the PCR value to seal to, hex
	Events []Event `json:"events,omitempty"` // measure: the guest's answer
	Done   bool    `json:"done,omitempty"`   // the guest did what Mode asked
	Error  string  `json:"error,omitempty"`  // or why it could not
}

// Encode lays u out as the whole disk.
func (u Upgrade) Encode() ([]byte, error) {
	b, err := json.Marshal(u)
	if err != nil {
		return nil, err
	}
	if len(b) > UpgradeDiskSize {
		return nil, errors.New("vault upgrade: record too large")
	}
	return append(b, make([]byte, UpgradeDiskSize-len(b))...), nil
}

// DecodeUpgrade reads the disk. It is strict: both sides treat the other's
// words as untrusted input.
func DecodeUpgrade(disk []byte) (Upgrade, error) {
	var u Upgrade
	if len(disk) > UpgradeDiskSize {
		return u, errors.New("vault upgrade: record too large")
	}
	if err := strictjson.Unmarshal(bytes.TrimRight(disk, "\x00"), &u); err != nil {
		return u, errors.New("vault upgrade: malformed record")
	}
	switch u.Mode {
	case UpgradeMeasure:
		if u.Target != "" {
			return u, errors.New("vault upgrade: malformed record")
		}
	case UpgradeReseal:
		if _, err := u.TargetValue(); err != nil || len(u.Events) != 0 {
			return u, errors.New("vault upgrade: malformed record")
		}
	default:
		return u, errors.New("vault upgrade: unknown mode")
	}
	if len(u.Events) > 8 || len(u.Error) > 512 {
		return u, errors.New("vault upgrade: malformed record")
	}
	return u, nil
}

// TargetValue is Target as a PCR value.
func (u Upgrade) TargetValue() ([32]byte, error) {
	var v [32]byte
	b, err := hex.DecodeString(u.Target)
	if err != nil || len(b) != len(v) {
		return v, errors.New("vault upgrade: bad target")
	}
	copy(v[:], b)
	return v, nil
}
