package agent

import (
	"errors"
	"fmt"
	"strings"

	"scuro/internal/digest"
	"scuro/internal/tpm"
	"scuro/internal/vaultformat"
)

// A vault is a VM's persistent encrypted disk (policy resources.vault_mib),
// mounted at /vault. It outlives the VM; the key to it does not live on the
// host. The agent seals the key into the VM's virtual TPM, to the boot's
// measurements, so only a boot of the same kernel command line, agent and
// workload gets it back. See docs/storage.md.

// Vault modes, from scuro.vault= on the kernel command line. The helper sets
// it; these must match internal/vm.
const (
	vaultCmdlineKey = "scuro.vault"
	VaultSeal       = "seal"  // AES-256-XTS, key sealed in the vTPM
	VaultPlain      = "plain" // no encryption (the policy opted out)

	vaultSerial = "scuro-vault"
	vaultDMName = "scuro-vault"
	// VaultPCR holds the measurements the key is sealed to. PCR 15 (the
	// attested log) also carries per-run values such as the router's key.
	VaultPCR = 14
)

// ParseVaultMode returns the mode the host asked for. Anything but an exact
// "plain" means seal, so a missing or garbled value fails safe.
func ParseVaultMode(cmdline string) string {
	mode := VaultSeal
	for _, f := range strings.Fields(cmdline) {
		if v, ok := strings.CutPrefix(f, vaultCmdlineKey+"="); ok {
			mode = VaultSeal
			if v == VaultPlain {
				mode = VaultPlain
			}
		}
	}
	return mode
}

const (
	vaultHeaderSectors = vaultformat.HeaderSectors
	vaultHeaderSize    = vaultformat.HeaderSize
	vaultKindSealed    = vaultformat.KindSealed
	vaultKindPlain     = vaultformat.KindPlain
)

type vaultHeader struct {
	kind       uint32
	blob       []byte
	next       []byte // the key sealed to an approved later boot (see vaultformat.Header)
	upgradable bool
}

var errVaultEmpty = vaultformat.ErrEmpty

func (h vaultHeader) encode() ([]byte, error) {
	return (vaultformat.Header{Kind: h.kind, Blob: h.blob, Next: h.next}).Encode()
}
func decodeVaultHeader(b []byte) (vaultHeader, error) {
	h, err := vaultformat.DecodeHeader(b)
	return vaultHeader{kind: h.Kind, blob: h.Blob, next: h.Next, upgradable: h.Upgradable}, err
}

// Vault event names (extended into VaultPCR).
const (
	EventVaultCmdline  = vaultformat.EventCmdline
	EventVaultAgent    = vaultformat.EventAgent
	EventVaultWorkload = vaultformat.EventWorkload
)

// VaultEvents are what the vault key is sealed to.
func VaultEvents(cmdline, agentSum, workloadSum string) []tpm.Event {
	var out []tpm.Event
	for _, e := range vaultformat.Events(cmdline, agentSum, workloadSum) {
		out = append(out, tpm.Event{Name: e.Name, Value: e.Value})
	}
	return out
}

// MeasureVault extends VaultPCR with the vault events. Call it once per boot,
// before sealing or unsealing, and before anything untrusted runs.
func (m *Measurer) MeasureVault(cmdline string) error {
	if m == nil {
		return errors.New("vault: no TPM to measure into")
	}
	agentSum, err := digest.FileHex("/proc/self/exe")
	if err != nil {
		return err
	}
	workSum, err := digest.FileHex(WorkloadPath)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	events := VaultEvents(cmdline, agentSum, workSum)
	for _, e := range events {
		if err := m.tpm.Extend(VaultPCR, e.Digest()); err != nil {
			return fmt.Errorf("tpm: measuring %s: %w", e.Name, err)
		}
	}
	m.vaultEvents = events
	return nil
}

// VaultMeasured returns what MeasureVault extended into VaultPCR this boot.
func (m *Measurer) VaultMeasured() []tpm.Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]tpm.Event(nil), m.vaultEvents...)
}

// SealKeyTo seals key to a VaultPCR value another boot will reach.
func (m *Measurer) SealKeyTo(value [32]byte, key []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tpm.SealTo(VaultPCR, value, key)
}

// ErrVaultMaintenance ends a boot that only served an approved vault
// upgrade: the work is done (or was refused) and the workload must not start.
var ErrVaultMaintenance = errors.New("vault: maintenance boot finished. The workload does not start")

// vaultKeys is the part of the TPM an upgrade needs.
type vaultKeys interface {
	VaultMeasured() []tpm.Event
	UnsealKey(blob []byte) ([]byte, error)
	SealKeyTo(value [32]byte, key []byte) ([]byte, error)
}

// serveUpgrade does what an upgrade disk asks of this boot and returns the
// record to write back, and the header to write when it changed. It never
// returns the key, and whatever happens the caller must not start the
// workload: the host asked for maintenance, not for a run.
func serveUpgrade(up vaultformat.Upgrade, head vaultHeader, fresh bool, k vaultKeys) (vaultformat.Upgrade, *vaultHeader) {
	refuse := func(why string) (vaultformat.Upgrade, *vaultHeader) {
		up.Done, up.Error = false, why
		return up, nil
	}
	if fresh || head.kind != vaultKindSealed || len(head.blob) == 0 {
		return refuse("this VM has no sealed vault yet")
	}
	switch up.Mode {
	case vaultformat.UpgradeMeasure:
		up.Events = nil
		for _, e := range k.VaultMeasured() {
			up.Events = append(up.Events, vaultformat.Event{Name: e.Name, Value: e.Value})
		}
		up.Done, up.Error = true, ""
		return up, nil
	case vaultformat.UpgradeReseal:
		target, err := up.TargetValue()
		if err != nil {
			return refuse("bad target")
		}
		key, err := k.UnsealKey(head.blob)
		if errors.Is(err, tpm.ErrLocked) {
			return refuse("this boot is not the one the vault is sealed to")
		}
		if err != nil {
			return refuse("unsealing the key failed")
		}
		defer wipe(key)
		next, err := k.SealKeyTo(target, key)
		if err != nil {
			return refuse("sealing the key to the new boot failed")
		}
		head.next = next
		if _, err := head.encode(); err != nil {
			return refuse("the vault header cannot hold a second key")
		}
		up.Done, up.Error = true, ""
		return up, &head
	}
	return refuse("unknown request")
}

// openVaultKey returns the vault key for this boot. The first blob is tried
// first; when it is sealed to another boot and an approved upgrade left a
// second one, that is tried too, and on success it becomes the only blob:
// the upgrade is complete and the earlier boot no longer opens this header.
// changed reports that head must be written back.
func openVaultKey(head *vaultHeader, k vaultKeys) (key []byte, changed bool, err error) {
	key, err = k.UnsealKey(head.blob)
	if errors.Is(err, tpm.ErrLocked) && len(head.next) > 0 {
		if key, err = k.UnsealKey(head.next); err == nil {
			head.blob, head.next = head.next, nil
			return key, true, nil
		}
	}
	if err != nil {
		return nil, false, err
	}
	// A header written before upgrades existed is rewritten by the agent
	// that can open it, which marks it as able to take part in one.
	return key, !head.upgradable, nil
}

// SealKey seals key to the current VaultPCR.
func (m *Measurer) SealKey(key []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tpm.Seal(VaultPCR, key)
}

// UnsealKey returns the key in blob, or tpm.ErrLocked.
func (m *Measurer) UnsealKey(blob []byte) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tpm.Unseal(VaultPCR, blob)
}
