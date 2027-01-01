// Package proto is the wire format between the guest agent and the host
// over vsock.
//
// Every message is one frame: a 4-byte big-endian body length, then the
// body. The body is a 1-byte message type followed by a strict JSON object.
// Frames are capped at MaxFrame bytes and decoded with unknown fields
// rejected, so a hostile guest cannot make the host parse anything large or
// unexpected.
//
// A connect stream carries exactly one ConnectRequest from the guest and one
// ConnectReply from the router; after an OK reply the connection is a raw
// byte stream to the destination.
package proto

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"scuro/internal/buildinfo"
	"scuro/internal/strictjson"
	"scuro/internal/tpm"
)

// MaxFrame is the largest frame body accepted, in bytes.
const MaxFrame = 16 << 10

// Type identifies a message.
type Type uint8

const (
	TypeConnectRequest Type = 1
	TypeConnectReply   Type = 2
)

// Well-known vsock ports.
const (
	// PortConnect is where the router listens on the host for connect
	// streams from guests.
	PortConnect = 5000
	// PortControl is where the host daemon listens for agent control
	// streams. Today that is key enrollment (see package chansec): the agent
	// connects once at boot, before the workload starts, and the router pins
	// the key it presents.
	PortControl = 5001
)

// ServicePort is the guest vsock port on which an agent accepts forwarded
// VM-to-VM connections. One fixed port is used; the target TCP port inside
// the guest travels in an InboundHeader frame.
const ServicePort = 5002

// ConnectRequest asks the router for a TCP stream. Exactly one of Host and
// VM is set.
type ConnectRequest struct {
	// Host is a DNS name or an IP literal outside the VM.
	Host string `json:"host,omitempty"`
	// VM is the name of another Scuro workload.
	VM   string `json:"vm,omitempty"`
	Port int    `json:"port"`
	// CA, when set (Host, VM and Port empty), asks for the certificate of
	// this VM's egress inspection CA instead of a stream. The router answers
	// with one TypeCAReply. The agent installs it into the workload's trust
	// bundle so read_only egress rules can work.
	CA bool `json:"ca,omitempty"`
	// NamePlaceholders, with CA, asks for CAReply.Placeholders. Each side refuses a
	// field that it does not know, so the router sends that list only to an agent
	// that asks, and an agent asks an older router again without this.
	NamePlaceholders bool `json:"name_placeholders,omitempty"`
	// Restart, when set (Host, VM and Port empty), asks the host to start
	// this VM again from its saved policy and image once it has powered
	// off: a reboot inside a machine whose root is its vault. The router
	// answers with one ConnectReply.
	Restart bool `json:"restart,omitempty"`
}

// TypeCAReply answers a ConnectRequest with CA set.
const TypeCAReply Type = 8

// CAReply carries the public certificate (PEM) of the VM's inspection CA. The
// key never leaves the router.
type CAReply struct {
	Code string `json:"code"`
	PEM  string `json:"pem,omitempty"`
	// Env is KEY=VALUE entries for the workload's environment: the
	// placeholder of each credential-swap secret in the VM's policy, and the
	// real value of each verify secret. Left out for a VM with no secrets.
	Env []string `json:"env,omitempty"`
	// Placeholders names the variables in Env that hold a placeholder and not a
	// real value. Only the router knows this: a real value can look the same. Sent
	// only for ConnectRequest.NamePlaceholders.
	Placeholders []string `json:"placeholders,omitempty"`
	// Swaps are the credential swaps the guest's own agent makes in plain
	// HTTP requests to other VMs, which the router cannot read because they
	// are encrypted end to end. The agent keeps these values; the workload
	// only ever gets the placeholder (in Env).
	Swaps []VMSwap `json:"swaps,omitempty"`
	// Ports are the local ports the policy opens in the guest (the policy's
	// network.local_ports). VM "host" is a host service.
	Ports []LocalPort `json:"ports,omitempty"`
	// Login is the owner's account for a machine whose root is its vault,
	// made on its first start. Left out when the host has none to give.
	Login *Login `json:"login,omitempty"`
}

// LocalPort asks the agent to listen on 127.0.0.1:Local and connect each
// stream to Port on VM (or on the host, for "host").
type LocalPort struct {
	Local int    `json:"local"`
	VM    string `json:"vm"`
	Port  int    `json:"port"`
}

// VMSwap tells the guest agent to put Value into Header of the HTTP requests
// the workload sends to the listed VM names (NAME.scuro), wherever the
// request carries Placeholder.
type VMSwap struct {
	Placeholder string   `json:"placeholder"`
	Value       []byte   `json:"value"` // base64 in JSON; the agent wipes its copy
	Hosts       []string `json:"hosts"`
	Header      string   `json:"header"`
	Format      string   `json:"format,omitempty"`
}

// Reply codes.
const (
	CodeOK            = "ok"
	CodeBadRequest    = "bad_request"
	CodeDenied        = "denied"
	CodeRateLimited   = "rate_limited"
	CodeResolveFailed = "resolve_failed"
	CodeConnectFailed = "connect_failed"
	// CodeInstanceChanged: another boot took the VM's name since the caller
	// read its instance, or the instance cannot be confirmed. Not a refusal
	// of the caller.
	CodeInstanceChanged = "instance_changed"
	// CodeStopped: the boot the caller read is no longer running and no
	// other boot has the name. Not a refusal of the caller.
	CodeStopped = "stopped"
	// CodeUnsupported: the guest agent does not know the request kind, so
	// it was built before this host's agent.
	CodeUnsupported = "unsupported"
	// CodeServiceUnavailable: the guest agent cannot connect to the service
	// of a host port check.
	CodeServiceUnavailable = "service_unavailable"
	// CodeUnconfirmed: the guest agent got the request and did not confirm it.
	// Its outcome is unknown, so nothing may send it again by itself.
	CodeUnconfirmed = "unconfirmed"
)

// ConnectReply answers a ConnectRequest. A guest gets only the Code: the
// router sends it no Message, because the reason for a refusal describes the
// host. Message is used between the host's own programs (exec).
type ConnectReply struct {
	Code    string `json:"code"`
	Message string `json:"message,omitempty"`
	// Cross, on a successful request for a VM on a paired host (NAME.PEER),
	// is the certificate this host's helper made for that VM's key. The agent
	// checks it against its own CA and runs its end-to-end session with
	// exactly that key. The router only carries it.
	Cross []byte `json:"cross,omitempty"`
}

// InboundHeader precedes a VM-to-VM stream delivered to a guest agent on
// ServicePort, telling it which local port the caller was allowed to reach
// and who the caller is.
type InboundHeader struct {
	From string `json:"from"`
	Port int    `json:"port"`
	// Cross, when From is a VM on a paired host (NAME.PEER), is the
	// certificate this host's helper made for that VM's key, for the agent to
	// check against its own CA.
	Cross []byte `json:"cross,omitempty"`
	// Attest, when set, is a nonce: instead of a stream to a port, the host
	// asks the agent for a TPM quote over its measurements (Port is 0, From
	// is the host). The agent answers with one AttestReply.
	Attest []byte `json:"attest,omitempty"`
	// Shutdown, when set, asks the agent for a clean stop (Port is 0, From is
	// the host): it stops the workload, wipes GPU memory and powers off. The
	// agent answers with one TypeShutdownReply before it starts.
	Shutdown bool `json:"shutdown,omitempty"`
	// Stats, when set, asks the agent for a health and resource report (Port
	// is 0, From is the host). The agent answers with one TypeStatsReply.
	Stats bool `json:"stats,omitempty"`
	// Exec, when set, asks the agent to run a command or copy files as the
	// workload's user (Port is 0, From is the host). The agent answers with
	// one TypeExecReply, then the connection carries exec frames (exec.go).
	Exec *ExecRequest `json:"exec,omitempty"`
	// ProbePort asks whether the agent can open a local TCP port. Port is
	// zero and From is the host. No application bytes cross the connection.
	ProbePort int `json:"probe_port,omitempty"`
}

// TypeProbeReply answers a port check with a ConnectReply.
const TypeProbeReply Type = 11

// TypeStatsReply answers a stats request on ServicePort with a StatsReply. It
// has the number of TypeCAReply, and the two never meet: the router sends that
// one on its own port, and the agent this one on ServicePort.
const TypeStatsReply Type = 8

// StatsReply is a guest's own view of its load. Sizes are MiB; a total of 0
// means that disk does not exist in this VM. CPUPercent is the share of CPU
// time spent busy since the previous request (since boot for the first).
type StatsReply struct {
	ExecReady    *bool              `json:"exec_ready,omitempty"` // nil for older agents
	Build        buildinfo.Identity `json:"build"`
	CPUPercent   int                `json:"cpu_percent"`
	MemUsedMiB   int64              `json:"mem_used_mib"`
	MemTotalMiB  int64              `json:"mem_total_mib"`
	ScratchUsed  int64              `json:"scratch_used_mib,omitempty"`
	ScratchTotal int64              `json:"scratch_total_mib,omitempty"`
	VaultUsed    int64              `json:"vault_used_mib,omitempty"`
	VaultTotal   int64              `json:"vault_total_mib,omitempty"`
	// NetCheck is the guest's own test that it has no way out except the
	// router: NetIsolated or NetLeak. Empty while the test is still running,
	// and from agents built before it existed.
	NetCheck string `json:"net_check,omitempty"`
}

// StatsReply.NetCheck values.
const (
	NetIsolated = "isolated"
	NetLeak     = "leak"
)

// TypeShutdownReply answers a shutdown request on ServicePort with a
// ConnectReply body (CodeOK).
const TypeShutdownReply Type = 7

// TypeAttestReply answers an attestation request on ServicePort.
const TypeAttestReply Type = 5

// AttestReply is a TPM quote and the event log that explains the PCR.
type AttestReply struct {
	Quote     []byte      `json:"quote,omitempty"`     // TPMS_ATTEST, signed
	Signature []byte      `json:"signature,omitempty"` // TPMT_SIGNATURE
	Events    []tpm.Event `json:"events,omitempty"`
	Error     string      `json:"error,omitempty"`
}

// TypeEnrollTPM follows a successful enrollment: the agent sends the public
// part of its TPM attestation key, and the router pins it with the channel
// key. Agents without a TPM, and older ones, send nothing.
const TypeEnrollTPM Type = 6

// EnrollTPM carries the attestation key (TPMT_PUBLIC).
type EnrollTPM struct {
	AK []byte `json:"ak"`
}

const TypeInboundHeader Type = 3

// TypeEnrollReply answers an enrollment stream on PortControl with a
// ConnectReply body: CodeOK once the key is pinned, CodeDenied otherwise.
const TypeEnrollReply Type = 4

// Write sends one frame of at most MaxFrame bytes.
func Write(w io.Writer, t Type, v any) error { return WriteMax(w, t, v, MaxFrame) }

// WriteMax sends one frame of at most max bytes.
func WriteMax(w io.Writer, t Type, v any, max uint32) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if uint64(len(body))+1 > uint64(max) {
		return fmt.Errorf("%w: message is %d bytes, limit is %d", ErrTooLarge, len(body)+1, max)
	}
	buf := make([]byte, 5+len(body))
	binary.BigEndian.PutUint32(buf, uint32(len(body)+1))
	buf[4] = byte(t)
	copy(buf[5:], body)
	_, err = w.Write(buf)
	return err
}

// ErrTooLarge is returned for frames over MaxFrame.
var ErrTooLarge = errors.New("proto: frame too large")

// DiscardMax drains one bounded frame without decoding or allocating its body.
func DiscardMax(r io.Reader, max uint32) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > max {
		return ErrTooLarge
	}
	_, err := io.CopyN(io.Discard, r, int64(n))
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return err
}

// Read reads one frame of type want, at most MaxFrame bytes, into v. It
// reads exactly the frame and nothing after it, so the caller can use r as a
// raw stream afterwards.
func Read(r io.Reader, want Type, v any) error { return ReadMax(r, want, v, MaxFrame) }

// ReadMax is Read with a different size limit.
func ReadMax(r io.Reader, want Type, v any, max uint32) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 {
		return errors.New("proto: empty frame")
	}
	if n > max {
		return ErrTooLarge
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return err
	}
	if Type(body[0]) != want {
		return fmt.Errorf("proto: got message type %d, want %d", body[0], want)
	}
	if err := strictjson.Unmarshal(body[1:], v); err != nil {
		return fmt.Errorf("proto: %w", err)
	}
	return nil
}
