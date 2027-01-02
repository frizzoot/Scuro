package agent

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"scuro/internal/chansec"
	"scuro/internal/secret"
)

// PeerSerial is the virtio serial of the read-only disk on which the host's
// helper hands this VM its end-to-end identity (see chansec.PeerCA).
const PeerSerial = "scuro-peer"

// ParseEndToEnd reports whether the host asked for end-to-end encryption of
// VM-to-VM streams (scuro.e2e=on). When it did, the peer disk must be there:
// a VM never falls back to plain text because a disk is missing.
func ParseEndToEnd(cmdline string) bool {
	for _, f := range strings.Fields(cmdline) {
		if f == "scuro.e2e=on" {
			return true
		}
	}
	return false
}

// LoadPeer reads this VM's end-to-end identity from the disk at path. The key
// then lives only in the agent's locked memory; the workload, another user,
// can read neither the disk nor the agent.
func LoadPeer(path string) (*chansec.Peer, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("end-to-end identity: %w", err)
	}
	defer f.Close()
	// Straight into locked memory: a block device has no size for
	// secret.ReadFile to go by, and the key must not pass through the heap.
	buf, err := secret.New(chansec.PeerDiskSize)
	if err != nil {
		return nil, err
	}
	defer buf.Destroy()
	if _, err := io.ReadFull(f, buf.Bytes()); err != nil {
		return nil, fmt.Errorf("end-to-end identity: %w", err)
	}
	return chansec.ParsePeerDisk(buf.Bytes())
}

// e2eClient starts the end-to-end session to the VM called name over c, a
// stream the router has just connected to it. The router only ever carries
// what comes out of this session.
func e2eClient(peer *chansec.Peer, c net.Conn, name string) (net.Conn, error) {
	tc, err := peer.Client(c, name, handshakeTimeout)
	if err != nil {
		return nil, fmt.Errorf("end-to-end handshake with %s failed (if its image is older than end-to-end encryption, rebuild it): %w", name, err)
	}
	return tc, nil
}

// e2eClientCross is e2eClient for a VM on a paired host, whose key cross (a
// certificate from this host's helper) vouches for.
func e2eClientCross(peer *chansec.Peer, c net.Conn, cross []byte, name string) (net.Conn, error) {
	tc, err := peer.ClientCross(c, cross, name, handshakeTimeout)
	if err != nil {
		return nil, fmt.Errorf("end-to-end handshake with %s failed (its image may be older than end-to-end encryption between hosts, or its host did not confirm its key): %w", name, err)
	}
	return tc, nil
}

// e2eServerCross accepts the session from the VM called from on a paired host,
// vouched for by cross. A stream that does not start as TLS, or arrives
// without a certificate, is refused.
func e2eServerCross(peer *chansec.Peer, c net.Conn, cross []byte, from string) (net.Conn, error) {
	if len(cross) == 0 {
		c.Close()
		return nil, errors.New("stream from " + from + " came without a certificate for its key")
	}
	c.SetReadDeadline(time.Now().Add(handshakeTimeout))
	first := make([]byte, 1)
	if _, err := io.ReadFull(c, first); err != nil {
		c.Close()
		return nil, err
	}
	if !chansec.LooksLikeTLS(first[0]) {
		c.Close()
		return nil, errors.New("stream from " + from + " is not end-to-end encrypted; set network.end_to_end to off_insecure on both VMs, or rebuild its image")
	}
	return peer.ServerCross(&prefixed{Conn: c, head: first}, cross, from, handshakeTimeout)
}

// e2eServer accepts the end-to-end session from the VM called from. A stream
// that starts in plain text comes from an agent without end-to-end
// encryption, and is refused with a hint rather than piped through.
func e2eServer(peer *chansec.Peer, c net.Conn, from string) (net.Conn, error) {
	c.SetReadDeadline(time.Now().Add(handshakeTimeout))
	first := make([]byte, 1)
	if _, err := io.ReadFull(c, first); err != nil {
		c.Close()
		return nil, err
	}
	if !chansec.LooksLikeTLS(first[0]) {
		c.Close()
		return nil, errors.New("stream from " + from + " is not end-to-end encrypted; rebuild its image so it has the current agent, or set network.end_to_end to off_insecure on both VMs")
	}
	return peer.Server(&prefixed{Conn: c, head: first}, from, handshakeTimeout)
}

// prefixed puts bytes already read back in front of a connection.
type prefixed struct {
	net.Conn
	head []byte
}

func (p *prefixed) Read(b []byte) (int, error) {
	if len(p.head) > 0 {
		n := copy(b, p.head)
		p.head = p.head[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

// CloseWrite passes a half-close through when the connection has one.
func (p *prefixed) CloseWrite() error {
	if cw, ok := p.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return p.Conn.Close()
}
