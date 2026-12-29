package agent

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"scuro/internal/chansec"
	"scuro/internal/proto"
	"scuro/internal/vsock"
)

// ParseTrust reads the router's public-key fingerprint (scuro.trust=PIN) from the kernel
// command line. It returns nil with no error when the host did not set one,
// which means this VM runs without a secure channel.
func ParseTrust(cmdline string) (chansec.TrustPin, error) {
	var key chansec.TrustPin
	for _, f := range strings.Fields(cmdline) {
		v, ok := strings.CutPrefix(f, chansec.CmdlineKey+"=")
		if !ok {
			continue
		}
		if key != nil {
			return nil, errors.New("trust: router key given twice")
		}
		k, err := chansec.DecodePin(v)
		if err != nil {
			return nil, fmt.Errorf("trust: %w", err)
		}
		key = k
	}
	return key, nil
}

// Channel is the agent's side of its links to the router. A nil *Channel
// means plaintext: no keys, no checks, the behaviour before secure channels.
type Channel struct {
	ID     *chansec.Identity
	Router chansec.TrustPin // pinned from the kernel command line
	// AK is the TPM attestation key's public area, sent with enrollment so
	// the router pins it too; nil without a TPM.
	AK []byte
}

// NewChannel makes this boot's key. The key lives only in the agent's memory:
// it is never written to disk, and the workload, which runs as another user,
// cannot read it.
func NewChannel(router chansec.TrustPin) (*Channel, error) {
	id, err := chansec.NewIdentity("agent.scuro")
	if err != nil {
		return nil, err
	}
	return &Channel{ID: id, Router: router}, nil
}

// Enroll registers this boot's key with the router. It must finish before the
// workload starts: the router pins the first key it sees for this VM. It
// retries for a while, because the daemon registers the VM only once the
// helper has started it, which can race a fast boot.
func (ch *Channel) Enroll(dial func() (net.Conn, error), wait time.Duration) error {
	deadline := time.Now().Add(wait)
	delay := 25 * time.Millisecond
	var last error
	for {
		last = ch.enrollOnce(dial)
		if last == nil {
			return nil
		}
		if errors.Is(last, errEnrollDenied) || time.Now().After(deadline) {
			return fmt.Errorf("enroll with router: %w", last)
		}
		time.Sleep(min(delay, time.Until(deadline)))
		delay = min(delay*2, 250*time.Millisecond)
	}
}

var errEnrollDenied = errors.New("router refused this key")

func (ch *Channel) enrollOnce(dial func() (net.Conn, error)) error {
	c, err := dial()
	if err != nil {
		return err
	}
	tc, err := ch.ID.Client(c, chansec.Pinned(ch.Router), handshakeTimeout)
	if err != nil {
		return err
	}
	defer tc.Close()
	tc.SetDeadline(time.Now().Add(handshakeTimeout))
	var rep proto.ConnectReply
	if err := proto.Read(tc, proto.TypeEnrollReply, &rep); err != nil {
		return err
	}
	if rep.Code != proto.CodeOK {
		return errEnrollDenied
	}
	if ch.AK != nil {
		return proto.Write(tc, proto.TypeEnrollTPM, proto.EnrollTPM{AK: ch.AK})
	}
	return nil
}

// DialSecure wraps dial so every stream to the router is authenticated both
// ways and encrypted.
func (ch *Channel) DialSecure(dial func() (net.Conn, error)) func() (net.Conn, error) {
	return func() (net.Conn, error) {
		c, err := dial()
		if err != nil {
			return nil, err
		}
		return ch.ID.Client(c, chansec.Pinned(ch.Router), handshakeTimeout)
	}
}

// AcceptSecure authenticates a stream the router opened to this guest.
func (ch *Channel) AcceptSecure(c net.Conn) (net.Conn, error) {
	return ch.ID.Server(c, chansec.Pinned(ch.Router), handshakeTimeout)
}

// DialControl connects to the router's enrollment port on the host.
func DialControl() (net.Conn, error) {
	return vsock.Dial(vsock.CIDHost, proto.PortControl, 10*time.Second)
}
