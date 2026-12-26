package peer

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"

	"scuro/internal/chansec"
	"scuro/internal/strictjson"
	"time"
)

const (
	handshakeTimeout = 10 * time.Second
	maxConns         = 32
	maxLine          = 32 << 10
	// maxEndorsement bounds an endorsement blob so a request line stays small.
	maxEndorsement = 16 << 10
)

// Reply codes, the same words the router uses for its own replies.
const (
	CodeOK            = "ok"
	CodeDenied        = "denied"
	CodeConnectFailed = "connect_failed"
	CodeRateLimited   = "rate_limited"
	CodeBadRequest    = "bad_request"
)

// Request is the one line a peer sends after the handshake. Op "ping" asks
// for the host's name. Op "connect" asks for a stream to port Port of VM VM
// on the receiving host, on behalf of the VM From on the sending host; the
// receiving router decides, and replies before any stream data.
type Request struct {
	Op   string `json:"op"`
	From string `json:"from,omitempty"`
	VM   string `json:"vm,omitempty"`
	Port int    `json:"port,omitempty"`
	// E2E says the calling VM has an end-to-end identity; Endorsement is its
	// host's signed statement of the VM's key, which the receiving helper
	// checks. Both are opaque to the routers that carry them.
	E2E         bool   `json:"e2e,omitempty"`
	Endorsement []byte `json:"endorsement,omitempty"`
}

// Reply answers a Request.
type Reply struct {
	Code string `json:"code"`
	Host string `json:"host,omitempty"`
	// Endorsement is the receiving host's signed statement of the called VM's
	// end-to-end key, when the VM has one.
	Endorsement []byte `json:"endorsement,omitempty"`
}

// Handler serves a "connect" request from the paired host peerName. It
// answers with reply (once, before any stream data; endorsement may be nil)
// and then carries the stream over c, returning when it ends. Serve closes c
// afterwards.
type Handler func(c net.Conn, peerName, fingerprint string, req Request, reply func(code string, endorsement []byte) error)

// pinnedServer accepts only hosts whose key is in the store, which is read on
// every handshake so a pairing or removal takes effect at once.
func pinnedServer(id *Identity, dir string) *tls.Config {
	return chansec.RequireHybrid(&tls.Config{
		Certificates: []tls.Certificate{id.Cert},
		ClientAuth:   tls.RequireAnyClientCert,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			pub, err := leafKey(raw)
			if err != nil {
				return err
			}
			st, err := LoadStore(dir)
			if err != nil {
				return err
			}
			if _, ok := st.ByFingerprint(Fingerprint(pub)); !ok {
				return errors.New("unknown peer")
			}
			return nil
		},
	})
}

// pinnedClient connects only to the host with fingerprint fp.
func pinnedClient(id *Identity, fp string) *tls.Config {
	return chansec.RequireHybrid(&tls.Config{
		Certificates:       []tls.Certificate{id.Cert},
		InsecureSkipVerify: true, // the key is pinned below instead of a chain
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			pub, err := leafKey(raw)
			if err != nil {
				return err
			}
			if Fingerprint(pub) != fp {
				return errors.New("peer key does not match the paired key")
			}
			return nil
		},
	})
}

func readLine(r *bufio.Reader) (string, error) {
	b, err := r.ReadSlice('\n')
	if err != nil {
		if errors.Is(err, bufio.ErrBufferFull) {
			return "", errors.New("line too long")
		}
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// bufConn reads what a bufio.Reader already took from the connection first,
// so no stream bytes are lost after a request or reply line.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// CloseWrite half-closes the underlying TLS connection.
func (c *bufConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func validRequest(q Request) bool {
	switch q.Op {
	case "ping":
		return true
	case "connect":
		return q.From != "" && q.VM != "" && len(q.From) <= 63 && len(q.VM) <= 63 && q.Port >= 1 && q.Port <= 65535 &&
			len(q.Endorsement) <= maxEndorsement && (q.E2E || len(q.Endorsement) == 0)
	}
	return false
}

// ServeConn answers one paired peer over c, which carries the TLS handshake
// itself (for example a bridged ssh channel), and closes nothing: the caller
// closes c when it returns.
func ServeConn(ctx context.Context, c net.Conn, id *Identity, dir, host string, logf func(string, ...any), handle Handler) {
	serveOne(ctx, c, pinnedServer(id, dir), dir, host, logf, handle)
}

func serveOne(ctx context.Context, c net.Conn, cfg *tls.Config, dir, host string, logf func(string, ...any), handle Handler) {
	c.SetDeadline(time.Now().Add(handshakeTimeout))
	tc := tls.Server(c, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		logf("Refused connection from %s: %v", c.RemoteAddr(), err)
		return
	}
	pub, err := leafKey([][]byte{tc.ConnectionState().PeerCertificates[0].Raw})
	if err != nil {
		return
	}
	st, err := LoadStore(dir)
	if err != nil {
		return
	}
	p, ok := st.ByFingerprint(Fingerprint(pub))
	if !ok {
		return // removed between handshake and now
	}
	rd := bufio.NewReaderSize(tc, maxLine)
	line, err := readLine(rd)
	if err != nil {
		return
	}
	var q Request
	if strictjson.Unmarshal([]byte(line), &q) != nil || !validRequest(q) {
		return
	}
	reply := func(code string, endorsement []byte) error {
		tc.SetWriteDeadline(time.Now().Add(handshakeTimeout))
		defer tc.SetWriteDeadline(time.Time{})
		if len(endorsement) > maxEndorsement {
			endorsement = nil
		}
		b, _ := json.Marshal(Reply{Code: code, Endorsement: endorsement})
		_, err := tc.Write(append(b, '\n'))
		return err
	}
	switch q.Op {
	case "ping":
		b, _ := json.Marshal(Reply{Code: CodeOK, Host: host})
		tc.Write(append(b, '\n'))
	case "connect":
		if handle == nil {
			reply(CodeDenied, nil)
			return
		}
		tc.SetDeadline(time.Time{})
		handle(&bufConn{Conn: tc, r: rd}, p.Name, p.Fingerprint, q, reply)
	}
}

// dial connects to p, checks its pinned key and sends q. It returns the
// connection and the reader positioned after the reply.
func dial(ctx context.Context, id *Identity, p Peer, q Request) (*tls.Conn, *bufio.Reader, Reply, error) {
	var rep Reply
	if p.Address == "" {
		return nil, nil, rep, fmt.Errorf("peer %s has no address (it paired by connecting here)", p.Name)
	}
	c, err := dialCarrier(ctx, p)
	if err != nil {
		return nil, nil, rep, err
	}
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(handshakeTimeout))
	tc := tls.Client(c, pinnedClient(id, p.Fingerprint))
	if err := tc.HandshakeContext(ctx); err != nil {
		err = carrierError(c, err)
		c.Close()
		return nil, nil, rep, err
	}
	b, _ := json.Marshal(q)
	if _, err := tc.Write(append(b, '\n')); err != nil {
		err = carrierError(c, err)
		c.Close()
		return nil, nil, rep, err
	}
	rd := bufio.NewReaderSize(tc, maxLine)
	line, err := readLine(rd)
	if err == nil {
		err = strictjson.Unmarshal([]byte(line), &rep)
	}
	if err != nil {
		err = carrierError(c, errors.New("no valid reply (the other host may have removed this one)"))
		c.Close()
		return nil, nil, rep, err
	}
	return tc, rd, rep, nil
}

// Ping connects to a paired peer and returns the host name it reports.
func Ping(ctx context.Context, id *Identity, p Peer) (string, error) {
	tc, _, rep, err := dial(ctx, id, p, Request{Op: "ping"})
	if err != nil {
		return "", err
	}
	tc.Close()
	if rep.Code != CodeOK {
		return "", fmt.Errorf("unexpected reply %q", rep.Code)
	}
	return rep.Host, nil
}

// Connect asks peer p for a stream and returns it once the peer's router has
// allowed it, with the reply (its endorsement of the called VM, if any). When
// the peer refuses, it returns the reply code and an error.
func Connect(ctx context.Context, id *Identity, p Peer, q Request) (net.Conn, Reply, error) {
	q.Op = "connect"
	tc, rd, rep, err := dial(ctx, id, p, q)
	if err != nil {
		return nil, Reply{Code: CodeConnectFailed}, err
	}
	if rep.Code != CodeOK {
		tc.Close()
		return nil, rep, fmt.Errorf("peer %s answered %s", p.Name, rep.Code)
	}
	tc.SetDeadline(time.Time{})
	return &bufConn{Conn: tc, r: rd}, rep, nil
}
