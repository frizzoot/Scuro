package peer

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
	"time"

	"scuro/internal/channelkey"
	"scuro/internal/chansec"
	"scuro/internal/strictjson"
	"scuro/internal/textsafe"
)

// Pairing makes two hosts peers. The operator starts it on one host, which
// shows a one-time code, and runs it on the other with that code. Over a TLS
// 1.3 connection that accepts any key for now, each side proves it knows the
// code with an HMAC that is bound to this exact TLS session and to both keys,
// so a man in the middle, who sits in two different sessions, cannot relay it.
// Then both screens show the same six digits, derived from the session, and
// each operator confirms they match. Only after both confirm are keys stored.

const (
	codeAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	// MaxPairAttempts is how many wrong codes end a pairing window.
	MaxPairAttempts = 3
	confirmTimeout  = 3 * time.Minute
	exporterLabel   = "EXPORTER-scuro-peer-pairing"
)

var errBadCode = errors.New("the pairing code did not match")

// CodeLen is the number of letters and digits in a pairing code.
const CodeLen = 10

// stretchRounds is how many PBKDF2 rounds turn the code into the proof key.
// Both hosts do it once per pairing (about a quarter of a second). It makes
// each guess of the code cost that much, so an attacker who captured a proof
// cannot test the 2^50 possible codes before the pairing window closes.
const stretchRounds = 600_000

// NewCode makes a one-time code like "K7QM2-XPD7R" (50 bits).
func NewCode() (string, error) {
	var raw [CodeLen]byte
	if _, err := randRead(raw[:]); err != nil {
		return "", err
	}
	out := make([]byte, 0, CodeLen+1)
	for i, b := range raw {
		if i == CodeLen/2 {
			out = append(out, '-')
		}
		out = append(out, codeAlphabet[int(b)%len(codeAlphabet)])
	}
	return string(out), nil
}

// NormalizeCode upper-cases a code and drops dashes and spaces.
func NormalizeCode(s string) string {
	s = strings.ToUpper(s)
	return strings.NewReplacer("-", "", " ", "").Replace(s)
}

// ValidCode reports whether s looks like a pairing code.
func ValidCode(s string) bool {
	n := NormalizeCode(s)
	if len(n) != CodeLen {
		return false
	}
	for _, c := range n {
		if !strings.ContainsRune(codeAlphabet, c) {
			return false
		}
	}
	return true
}

// Info describes the host on the other end, for the operator to confirm.
type Info struct {
	Host        string
	Fingerprint string
	Addr        string // where it can be reached, or "" if unknown
	SAS         string // six digits to compare, "123 456"
	SSHKey      string // the ssh key the other host offered, once both confirmed; "" if none
}

type keyMsg struct {
	SSHKey string `json:"ssh_key"`
}

// sshKeyRE matches the one kind of public key a peer uses: ed25519, with no
// options and no comment, so nothing it carries can be read as an
// authorized_keys option.
var sshKeyRE = regexp.MustCompile(`^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}$`)

// ValidSSHKey reports whether s is an ssh public key a peer may offer.
func ValidSSHKey(s string) bool { return sshKeyRE.MatchString(s) }

type hello struct {
	V    int    `json:"v"`
	Host string `json:"host"`
	Port int    `json:"port,omitempty"`
	// Key is the sender's long-lived host key (kept in its helper). It is
	// bound by the proof, so only a holder of the code can set it.
	Key   []byte `json:"key"`
	Proof string `json:"proof"`
}

type confirmMsg struct {
	Confirm bool `json:"confirm"`
}

// stretch turns the code into the key the proofs use. The salt is this TLS
// session's exporter value, so nothing can be precomputed for a code, and a
// proof captured in one session says nothing about another.
func stretch(code string, exporter []byte) ([]byte, error) {
	return pbkdf2.Key(sha256.New, NormalizeCode(code), append([]byte("scuro-peer-pair-stretch-v2\x00"), exporter...), stretchRounds, 32)
}

func proof(key []byte, role string, exporter []byte, fpClient, fpServer, ltClient, ltServer string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("scuro-peer-pair-v2\x00" + role + "\x00"))
	m.Write(exporter)
	m.Write([]byte(fpClient + fpServer + ltClient + ltServer))
	return hex.EncodeToString(m.Sum(nil))
}

func sas(exporter []byte, fpA, fpB string) string { // fpA, fpB: the long-lived keys
	f := []string{fpA, fpB}
	sort.Strings(f)
	h := sha256.New()
	h.Write([]byte("scuro-peer-sas-v1\x00"))
	h.Write(exporter)
	h.Write([]byte(f[0] + f[1]))
	n := binary.BigEndian.Uint32(h.Sum(nil)[:4]) % 1000000
	s := fmt.Sprintf("%06d", n)
	return s[:3] + " " + s[3:]
}

func pairingConfig(id *Identity, server bool) *tls.Config {
	c := chansec.RequireHybrid(&tls.Config{
		Certificates:       []tls.Certificate{id.Cert},
		InsecureSkipVerify: true, // identity is proven by the code, not a chain
	})
	if server {
		c.ClientAuth = tls.RequireAnyClientCert
	}
	return c
}

func writeJSON(c net.Conn, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = c.Write(append(b, '\n'))
	return err
}

func readJSON(r *bufio.Reader, v any) error {
	line, err := readLine(r)
	if err != nil {
		return err
	}
	return strictjson.Unmarshal([]byte(line), v)
}

// Ends is what one side brings to a pairing: a throwaway identity for the TLS
// session and the host's long-lived public key.
type Ends struct {
	Session *Identity
	Key     channelkey.PublicKey
	// SSHKey is the public ssh key this host offers, once both operators have
	// confirmed, so the other host can let it open the peer link over ssh.
	// Empty offers none.
	SSHKey string
}

// pairConn runs the shared steps on an established TLS connection. client is
// true for the side that dialled.
//
// The proofs bind the session and both long-lived keys. A client cannot cover
// the server's key before it has seen it, so the client's proof covers the
// session and its own key, and the server's covers the session and both.
func pairConn(tc *tls.Conn, me Ends, client bool, code, host string, port int, confirm func(Info) bool) (Info, error) {
	cs := tc.ConnectionState()
	if len(cs.PeerCertificates) == 0 {
		return Info{}, errors.New("no certificate")
	}
	theirSession, ok := channelkey.FromCrypto(cs.PeerCertificates[0].PublicKey)
	if !ok {
		return Info{}, errors.New("certificate key is not ML-DSA-65")
	}
	exp, err := cs.ExportKeyingMaterial(exporterLabel, nil, 32)
	if err != nil {
		return Info{}, err
	}
	defer clear(exp)
	var key []byte
	defer func() { clear(key) }()
	ourLT := Fingerprint(me.Key)
	sClient, sServer := Fingerprint(me.Session.Public), Fingerprint(theirSession)
	if !client {
		sClient, sServer = sServer, sClient
	}
	rd := bufio.NewReaderSize(tc, maxLine)
	var theirs hello
	okHello := func() bool {
		return theirs.V == 3 && len(theirs.Host) <= 253 && textsafe.Line(theirs.Host) == theirs.Host &&
			theirs.Port >= 0 && theirs.Port <= 65535 && len(theirs.Key) == channelkey.PublicKeySize
	}
	var theirLT string
	if client {
		if key, err = stretch(code, exp); err != nil {
			return Info{}, err
		}
		first := hello{V: 3, Host: host, Port: port, Key: me.Key, Proof: proof(key, "client", exp, sClient, sServer, ourLT, "")}
		if err := writeJSON(tc, first); err != nil {
			return Info{}, err
		}
		if err := readJSON(rd, &theirs); err != nil {
			return Info{}, errBadCode // the other side closes on a wrong code
		}
		if !okHello() {
			return Info{}, errors.New("unsupported pairing message")
		}
		theirLT = Fingerprint(channelkey.PublicKey(theirs.Key))
		if !hmac.Equal([]byte(proof(key, "server", exp, sClient, sServer, ourLT, theirLT)), []byte(theirs.Proof)) {
			return Info{}, errBadCode
		}
	} else {
		if err := readJSON(rd, &theirs); err != nil {
			return Info{}, err
		}
		if !okHello() {
			return Info{}, errors.New("unsupported pairing message")
		}
		// Only now: the rounds cost this host a quarter of a second, and anyone
		// who can connect can get this far without a code.
		if key, err = stretch(code, exp); err != nil {
			return Info{}, err
		}
		theirLT = Fingerprint(channelkey.PublicKey(theirs.Key))
		if !hmac.Equal([]byte(proof(key, "client", exp, sClient, sServer, theirLT, "")), []byte(theirs.Proof)) {
			return Info{}, errBadCode
		}
		second := hello{V: 3, Host: host, Port: port, Key: me.Key, Proof: proof(key, "server", exp, sClient, sServer, theirLT, ourLT)}
		if err := writeJSON(tc, second); err != nil {
			return Info{}, err
		}
	}
	info := Info{Host: theirs.Host, Fingerprint: theirLT, SAS: sas(exp, ourLT, theirLT)}
	if theirs.Port > 0 { // the port it serves peers on, not the pairing port
		if h, _, err := net.SplitHostPort(tc.RemoteAddr().String()); err == nil {
			info.Addr = net.JoinHostPort(h, fmt.Sprint(theirs.Port))
		}
	}
	tc.SetDeadline(time.Now().Add(confirmTimeout))
	okHere := confirm(info)
	if err := writeJSON(tc, confirmMsg{Confirm: okHere}); err != nil {
		return info, err
	}
	var other confirmMsg
	if err := readJSON(rd, &other); err != nil {
		return info, errors.New("the other host did not confirm")
	}
	if !okHere {
		return info, errors.New("pairing was cancelled here")
	}
	if !other.Confirm {
		return info, errors.New("pairing was cancelled on the other host")
	}
	// Both operators confirmed: swap the offered ssh keys. This is a courtesy,
	// so a failure here does not undo the pairing.
	offer := ""
	if ValidSSHKey(me.SSHKey) {
		offer = me.SSHKey
	}
	tc.SetDeadline(time.Now().Add(handshakeTimeout))
	// The server must consume the client's offer before sending its own.
	// Otherwise the client can receive the server's offer and kill its SSH
	// carrier while its own buffered offer is still in transit.
	receive := func() {
		var km keyMsg
		if readJSON(rd, &km) == nil && ValidSSHKey(km.SSHKey) {
			info.SSHKey = km.SSHKey
		}
	}
	if client {
		if writeJSON(tc, keyMsg{SSHKey: offer}) == nil {
			receive()
		}
	} else {
		receive()
		_ = writeJSON(tc, keyMsg{SSHKey: offer})
	}

	return info, nil
}

// Listen waits on ln for a host that knows code and returns it once both
// operators confirm. A wrong code counts against MaxPairAttempts; the window
// also ends when ctx does.
func Listen(ctx context.Context, ln net.Listener, me Ends, code, host string, port int, confirm func(Info) bool) (Info, error) {
	go func() { <-ctx.Done(); ln.Close() }()
	cfg := pairingConfig(me.Session, true)
	failed := 0
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return Info{}, errors.New("the pairing window ended")
			}
			return Info{}, err
		}
		c.SetDeadline(time.Now().Add(handshakeTimeout))
		tc := tls.Server(c, cfg)
		var info Info
		err = tc.HandshakeContext(ctx)
		if err == nil {
			info, err = pairConn(tc, me, false, code, host, port, confirm)
		}
		c.Close()
		if err == nil {
			return info, nil
		}
		if errors.Is(err, errBadCode) {
			failed++
			if failed >= MaxPairAttempts {
				return Info{}, errors.New("too many wrong codes. The pairing window is closed")
			}
		}
		if info.Fingerprint != "" {
			return info, err // reached the confirm step; report why it ended
		}
	}
}

// DialConn runs the pairing exchange over c, which is already connected to a
// host that is listening for pairing (for example through ssh), and closes c.
// wait is how long the start of the exchange may take.
func DialConn(ctx context.Context, c net.Conn, wait time.Duration, me Ends, code, host string, port int, confirm func(Info) bool) (Info, error) {
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(wait))
	tc := tls.Client(c, pairingConfig(me.Session, false))
	if err := tc.HandshakeContext(ctx); err != nil {
		return Info{}, CarrierError(c, err)
	}
	return pairConn(tc, me, true, code, host, port, confirm)
}
