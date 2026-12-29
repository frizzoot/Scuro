package agent

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"scuro/internal/digest"
	"scuro/internal/proto"
	"scuro/internal/tpm"
)

// TPM modes, from scuro.tpm= on the kernel command line. The helper sets it
// only when it gave the VM a virtual TPM.
const (
	tpmCmdlineKey = "scuro.tpm"
	TPMOff        = ""         // no TPM attached
	TPMOn         = "on"       // measure; carry on (with a warning) if the TPM fails
	TPMRequired   = "required" // measure, or refuse to start the workload
)

// ParseTPMMode returns what the host asked for. An unknown value counts as
// required, so a typo fails closed.
func ParseTPMMode(cmdline string) string {
	mode := TPMOff
	for _, f := range strings.Fields(cmdline) {
		if v, ok := strings.CutPrefix(f, tpmCmdlineKey+"="); ok {
			mode = v
			if v != TPMOn {
				mode = TPMRequired
			}
		}
	}
	return mode
}

// Measurer records what this guest booted into the TPM, and answers the
// host's attestation requests. A nil *Measurer means no TPM.
type Measurer struct {
	mu          sync.Mutex
	tpm         *tpm.TPM
	ak          uint32
	AKPub       []byte // the attestation key's public area, pinned by the router
	events      []tpm.Event
	vaultEvents []tpm.Event // what MeasureVault extended this boot
	agentSum    string
	workSum     string
}

// binaryDigests hashes the agent binary and workload file once per boot; both
// live on the immutable dm-verity root filesystem.
func (m *Measurer) binaryDigests() (string, string, error) {
	m.mu.Lock()
	a, w := m.agentSum, m.workSum
	m.mu.Unlock()
	if a != "" && w != "" {
		return a, w, nil
	}
	var err error
	if a, err = digest.FileHex("/proc/self/exe"); err != nil {
		return "", "", err
	}
	if w, err = digest.FileHex(WorkloadPath); err != nil {
		return "", "", err
	}
	m.mu.Lock()
	m.agentSum, m.workSum = a, w
	m.mu.Unlock()
	return a, w, nil
}

// NewMeasurer makes the attestation key on t.
func NewMeasurer(t *tpm.TPM) (*Measurer, error) {
	h, pub, err := t.CreateAK()
	if err != nil {
		return nil, fmt.Errorf("tpm: making the attestation key: %w", err)
	}
	return &Measurer{tpm: t, ak: h, AKPub: pub}, nil
}

// Measure extends the PCR with one event and logs it.
func (m *Measurer) Measure(name, value string) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e := tpm.Event{Name: name, Value: value}
	if err := m.tpm.Extend(tpm.PCR, e.Digest()); err != nil {
		return fmt.Errorf("tpm: measuring %s: %w", name, err)
	}
	m.events = append(m.events, e)
	return nil
}

// Attest answers one attestation request: a fresh quote of the PCR and the
// log that explains it.
func (m *Measurer) Attest(nonce []byte) proto.AttestReply {
	if m == nil {
		return proto.AttestReply{Error: "this VM has no TPM"}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	attest, sig, err := m.tpm.Quote(m.ak, nonce, tpm.PCR)
	if err != nil {
		return proto.AttestReply{Error: err.Error()}
	}
	return proto.AttestReply{Quote: attest, Signature: sig, Events: append([]tpm.Event(nil), m.events...)}
}

// MeasureBoot records the boot: the kernel command line (it carries the
// dm-verity root hashes of the image and every volume, the router's key and
// the per-run settings), the agent binary and the workload definition.
func (m *Measurer) MeasureBoot(cmdline string) error {
	if m == nil {
		return nil
	}
	agentSum, workSum, err := m.binaryDigests()
	if err != nil {
		return err
	}
	for _, e := range []tpm.Event{
		{Name: EventCmdline, Value: strings.TrimSpace(cmdline)},
		{Name: EventAgent, Value: agentSum},
		{Name: EventWorkload, Value: workSum},
	} {
		if err := m.Measure(e.Name, e.Value); err != nil {
			return err
		}
	}
	return nil
}

// Event names. EventStart is measured last before the workload runs, so the
// host can tell what was recorded before anything untrusted ran.
const (
	EventCmdline  = "kernel-cmdline"
	EventAgent    = "agent-sha256"
	EventWorkload = "workload-sha256"
	EventStart    = "workload-start"
)

// errNoTPM is returned when the host attached a TPM the guest cannot find.
var errNoTPM = errors.New("tpm: the host attached a TPM, but /dev/tpmrm0 is missing (kernel without TPM support?)")
