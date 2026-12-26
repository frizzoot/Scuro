package peer

import (
	"context"
	"crypto"
	"crypto/tls"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"scuro/internal/channelkey"
)

func newID(t *testing.T) (*Identity, string) {
	t.Helper()
	id, err := NewEphemeral()
	if err != nil {
		t.Fatal(err)
	}
	return id, t.TempDir()
}

func ends(t *testing.T) (Ends, *Identity) {
	t.Helper()
	sess, _ := newID(t)
	lt, _ := newID(t)
	return Ends{Session: sess, Key: lt.Public}, lt
}

func TestRemoteIdentitySigns(t *testing.T) {
	local, _ := newID(t)
	priv := local.Cert.PrivateKey.(crypto.Signer)
	id, err := NewRemoteIdentity(local.Public, local.Cert.Certificate[0], func(m []byte) ([]byte, error) {
		return priv.Sign(nil, m, nil)
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cli, _ := newID(t)
	st, _ := LoadStore(dir)
	st.Add(Peer{Name: "c", Fingerprint: cli.Fingerprint(), PairedAt: time.Now().UTC()})
	st.Save(dir)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Serve(ctx, ln, id, dir, "h", func(string, ...any) {}, nil)
	if _, err := Ping(ctx, cli, Peer{Name: "s", Address: ln.Addr().String(), Fingerprint: id.Fingerprint()}); err != nil {
		t.Fatal(err)
	}
	// A signer that returns junk fails the handshake.
	bad, _ := NewRemoteIdentity(local.Public, local.Cert.Certificate[0], func(m []byte) ([]byte, error) { return make([]byte, 64), nil })
	ln2, _ := net.Listen("tcp", "127.0.0.1:0")
	go Serve(ctx, ln2, bad, dir, "h", func(string, ...any) {}, nil)
	if _, err := Ping(ctx, cli, Peer{Name: "s", Address: ln2.Addr().String(), Fingerprint: bad.Fingerprint()}); err == nil {
		t.Fatal("handshake worked with a bad signature")
	}
}

func TestStoreStrict(t *testing.T) {
	fp := strings.Repeat("ab", 32)
	good := `{"version":2,"peers":[{"name":"lab","address":"10.0.0.2:7747","fingerprint":"` + fp + `","paired_at":"2026-11-15T00:00:00Z"}]}`
	if _, err := parseStore([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"unknown field": `{"version":2,"peers":[],"x":1}`,
		"bad version":   `{"version":1,"peers":[]}`,
		"digit start":   `{"version":2,"peers":[{"name":"9lab","fingerprint":"` + fp + `","paired_at":"2026-11-15T00:00:00Z"}]}`,
		"bad name":      `{"version":2,"peers":[{"name":"Lab!","fingerprint":"` + fp + `","paired_at":"2026-11-15T00:00:00Z"}]}`,
		"bad fp":        `{"version":2,"peers":[{"name":"lab","fingerprint":"zz","paired_at":"2026-11-15T00:00:00Z"}]}`,
		"bad address":   `{"version":2,"peers":[{"name":"lab","address":"nope","fingerprint":"` + fp + `","paired_at":"2026-11-15T00:00:00Z"}]}`,
		"trailing":      good + `{}`,
	} {
		if _, err := parseStore([]byte(bad)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestStoreAddRemove(t *testing.T) {
	dir := t.TempDir()
	st, _ := LoadStore(dir)
	p := Peer{Name: "lab", Fingerprint: strings.Repeat("ab", 32), PairedAt: time.Now().UTC()}
	if err := st.Add(p); err != nil {
		t.Fatal(err)
	}
	if st.Add(p) == nil {
		t.Fatal("duplicate accepted")
	}
	q := p
	q.Name = "other"
	if st.Add(q) == nil {
		t.Fatal("same key under a second name accepted")
	}
	if err := st.Save(dir); err != nil {
		t.Fatal(err)
	}
	st2, err := LoadStore(dir)
	if err != nil || len(st2.Peers) != 1 {
		t.Fatalf("reload: %v %v", st2, err)
	}
	if !st2.Remove("lab") || st2.Remove("lab") {
		t.Fatal("remove")
	}
}

func TestNickFrom(t *testing.T) {
	for in, want := range map[string]string{"Office-PC.local": "office-pc-local", "-x-": "x", "!!": "", "9lives": "lives", "x-": "x"} {
		if got := NickFrom(in); got != want {
			t.Errorf("NickFrom(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCode(t *testing.T) {
	c, err := NewCode()
	if err != nil || !ValidCode(c) || len(c) != CodeLen+1 {
		t.Fatalf("code %q %v", c, err)
	}
	if !ValidCode(strings.ToLower(c)) || ValidCode("short") || ValidCode("00000-00000") {
		t.Fatal("ValidCode")
	}
}

type pairOut struct {
	info Info
	err  error
}

func runPair(t *testing.T, listenCode, dialCode string, okL, okD bool) (pairOut, pairOut, Info, Info) {
	t.Helper()
	endsL, _ := ends(t)
	endsD, _ := ends(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var sasL, sasD Info
	lc := make(chan pairOut, 1)
	go func() {
		i, err := Listen(ctx, ln, endsL, listenCode, "lister", 7750, func(i Info) bool { sasL = i; return okL })
		lc <- pairOut{i, err}
	}()
	di, derr := Dial(ctx, ln.Addr().String(), endsD, dialCode, "dialer", 7747, func(i Info) bool { sasD = i; return okD })
	if derr != nil {
		cancel() // end the listener if it is still waiting
	}
	l := <-lc
	return l, pairOut{di, derr}, sasL, sasD
}

func TestPairSuccess(t *testing.T) {
	code, _ := NewCode()
	l, d, sl, sd := runPair(t, code, strings.ToLower(code), true, true)
	if l.err != nil || d.err != nil {
		t.Fatalf("listen %v dial %v", l.err, d.err)
	}
	if sl.SAS == "" || sl.SAS != sd.SAS {
		t.Fatalf("SAS differs: %q %q", sl.SAS, sd.SAS)
	}
	if l.info.Host != "dialer" || d.info.Host != "lister" {
		t.Fatalf("hosts %q %q", l.info.Host, d.info.Host)
	}
	if !strings.HasSuffix(l.info.Addr, ":7747") || !strings.HasSuffix(d.info.Addr, ":7750") {
		t.Fatalf("addrs %q %q", l.info.Addr, d.info.Addr)
	}
}

func TestPairWrongCode(t *testing.T) {
	_, d, _, _ := runPair(t, "AAAA-BBBB", "CCCC-DDDD", true, true)
	if d.err == nil {
		t.Fatal("wrong code accepted")
	}
}

func TestPairCancel(t *testing.T) {
	code, _ := NewCode()
	l, d, _, _ := runPair(t, code, code, true, false)
	if l.err == nil || d.err == nil {
		t.Fatalf("cancel not seen: %v %v", l.err, d.err)
	}
}

// What the other host says about itself reaches the operator's screen, so it is
// checked before anything else, also when the code is right.
func TestPairRefusesAnUnsafeHello(t *testing.T) {
	code, _ := NewCode()
	for name, change := range map[string]func(*hello){
		"control characters": func(h *hello) { h.Host = "lab\x1b[2J" },
		"line break":         func(h *hello) { h.Host = "lab\nConfirmed" },
		"hidden direction":   func(h *hello) { h.Host = "lab\u202e" },
		"port":               func(h *hello) { h.Port = 70000 },
		"negative port":      func(h *hello) { h.Port = -1 },
		"key":                func(h *hello) { h.Key = h.Key[:10] },
		"nothing":            func(*hello) {},
	} {
		listening, _ := ends(t)
		calling, _ := ends(t)
		a, b := net.Pipe()
		answer := make(chan error, 1)
		go func() {
			tc := tls.Server(a, pairingConfig(listening.Session, true))
			err := tc.Handshake()
			if err == nil {
				_, err = pairConn(tc, listening, false, code, "l", 0, func(Info) bool { return false })
			}
			a.Close()
			answer <- err
		}()
		tc := tls.Client(b, pairingConfig(calling.Session, false))
		b.SetDeadline(time.Now().Add(20 * time.Second))
		if err := tc.Handshake(); err != nil {
			t.Fatal(err)
		}
		cs := tc.ConnectionState()
		theirs, _ := channelkey.FromCrypto(cs.PeerCertificates[0].PublicKey)
		exp, _ := cs.ExportKeyingMaterial(exporterLabel, nil, 32)
		key, _ := stretch(code, exp)
		first := hello{V: 3, Host: "lab", Key: calling.Key,
			Proof: proof(key, "client", exp, Fingerprint(calling.Session.Public), Fingerprint(theirs), Fingerprint(calling.Key), "")}
		change(&first)
		writeJSON(tc, first) // the other end may close before it has read all of it
		go io.Copy(io.Discard, tc)
		if name == "nothing" {
			writeJSON(tc, confirmMsg{})
		}
		err := <-answer
		b.Close()
		if refused := err != nil && err.Error() == "unsupported pairing message"; refused != (name != "nothing") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPairLockout(t *testing.T) {
	endsL, _ := ends(t)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res := make(chan error, 1)
	go func() {
		_, err := Listen(ctx, ln, endsL, "AAAA-BBBB", "l", 0, func(Info) bool { return true })
		res <- err
	}()
	for i := 0; i < MaxPairAttempts; i++ {
		endsD, _ := ends(t)
		Dial(ctx, ln.Addr().String(), endsD, "ZZZZ-ZZZZ", "d", 0, func(Info) bool { return true })
	}
	if err := <-res; err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatalf("lockout: %v", err)
	}
}

func TestPingPinned(t *testing.T) {
	idS, dirS := newID(t)
	idC, dirC := newID(t)
	idX, _ := newID(t)
	// Server trusts the client; the client trusts the server.
	stS, _ := LoadStore(dirS)
	stS.Add(Peer{Name: "client", Fingerprint: idC.Fingerprint(), PairedAt: time.Now().UTC()})
	stS.Save(dirS)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Serve(ctx, ln, idS, dirS, "srv", func(string, ...any) {}, nil)
	srv := Peer{Name: "srv", Address: ln.Addr().String(), Fingerprint: idS.Fingerprint()}
	_ = dirC
	if h, err := Ping(ctx, idC, srv); err != nil || h != "srv" {
		t.Fatalf("ping: %q %v", h, err)
	}
	// A host the server has not paired is refused.
	if _, err := Ping(ctx, idX, srv); err == nil {
		t.Fatal("unpaired host was answered")
	}
	// A server with another key is refused by the client.
	bad := srv
	bad.Fingerprint = idX.Fingerprint()
	if _, err := Ping(ctx, idC, bad); err == nil {
		t.Fatal("wrong server key accepted")
	}
	// Removing the peer takes effect without a restart.
	stS.Remove("client")
	stS.Save(dirS)
	if _, err := Ping(ctx, idC, srv); err == nil {
		t.Fatal("removed peer still answered")
	}
}

func TestConnectStream(t *testing.T) {
	idS, dirS := newID(t)
	idC, _ := newID(t)
	stS, _ := LoadStore(dirS)
	stS.Add(Peer{Name: "client", Fingerprint: idC.Fingerprint(), PairedAt: time.Now().UTC()})
	stS.Save(dirS)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var got Request
	var from string
	go Serve(ctx, ln, idS, dirS, "srv", func(string, ...any) {}, func(c net.Conn, peerName, fingerprint string, q Request, reply func(string, []byte) error) {
		got, from = q, peerName
		if q.VM != "web" {
			reply(CodeDenied, nil)
			return
		}
		reply(CodeOK, []byte("endorsed"))
		io.Copy(c, c) // echo
	})
	srv := Peer{Name: "srv", Address: ln.Addr().String(), Fingerprint: idS.Fingerprint()}
	c, rep, err := Connect(ctx, idC, srv, Request{From: "app", VM: "web", Port: 8080})
	if err != nil || rep.Code != CodeOK || string(rep.Endorsement) != "endorsed" {
		t.Fatalf("connect: %+v %v", rep, err)
	}
	defer c.Close()
	c.Write([]byte("hello"))
	buf := make([]byte, 5)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("echo %q %v", buf, err)
	}
	if from != "client" || got.From != "app" || got.Port != 8080 {
		t.Fatalf("handler saw %q %+v", from, got)
	}
	if _, rep, err := Connect(ctx, idC, srv, Request{From: "app", VM: "db", Port: 1}); err == nil || rep.Code != CodeDenied {
		t.Fatalf("denied: %q %v", rep.Code, err)
	}
}
