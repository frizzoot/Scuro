package router

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"scuro/internal/proto"
)

const remoteCaller = `{"version":1,"name":"app","image":{"min_tier":"native"},
 "resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},
 "network":{"remote":[{"peer":"b","vm":"web","port":80}],"connect_rate":{"per_second":50,"burst":50}}}`

const remoteCallee = `{"version":1,"name":"web","image":{"min_tier":"native"},
 "resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},
 "network":{"end_to_end":"off_insecure","listen":[{"port":80,"from":["a/app"]}]}}`

// twoHosts wires router A (VM app) to router B (VM web) the way the peer
// package does: A's DialPeer hands the request to B's ServePeerStream.
func twoHosts(t *testing.T, calleePolicy string) (a *Router, app *VM) {
	t.Helper()
	a, app, _ = twoHostsE2E(t, calleePolicy, false)
	return a, app
}

// twoHostsE2E also makes both VMs end-to-end encrypted when e2e is set. The
// helpers are faked: an endorsement is "endorse:NAME" and a certificate is
// "cross:PEER:ENDORSEMENT", so a test can see what each router carried. The
// channel receives the inbound header the called VM got.
func twoHostsE2E(t *testing.T, calleePolicy string, e2e bool, configure ...func(*Router)) (a *Router, app *VM, headers chan proto.InboundHeader) {
	t.Helper()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	headers = make(chan proto.InboundHeader, 4)
	app = &VM{Name: "app", CID: 3, Policy: mustPolicy(t, remoteCaller), EndToEnd: e2e}
	web := &VM{Name: "web", CID: 4, Policy: mustPolicy(t, calleePolicy)}
	web.EndToEnd = mustPolicy(t, calleePolicy).Network.EndToEnd != "off_insecure"
	a = New(registry{"app": app}, quiet)
	b := New(registry{"web": web}, quiet)
	for _, f := range configure {
		f(b)
	}
	for _, r := range []*Router{a, b} {
		r.EndorseVM = func(name, peer string) ([]byte, error) { return []byte("endorse:" + name + "-for-" + peer), nil }
		r.CrossCert = func(peer string, e []byte) ([]byte, error) { return []byte("cross:" + peer + ":" + string(e)), nil }
	}
	b.DialVM = func(ctx context.Context, cid uint32) (net.Conn, error) {
		x, y := net.Pipe()
		go func() {
			var hdr proto.InboundHeader
			if err := proto.Read(y, proto.TypeInboundHeader, &hdr); err != nil || hdr.From != "app.a" || hdr.Port != 80 {
				y.Close()
				return
			}
			headers <- hdr
			io.Copy(y, y)
			y.Close()
		}()
		return x, nil
	}
	a.DialPeer = func(ctx context.Context, peer, from, vm string, port int, e2e bool, endorsement []byte) (net.Conn, string, []byte, error) {
		if peer != "b" {
			return nil, proto.CodeDenied, nil, errors.New("unknown peer")
		}
		client, server := net.Pipe()
		type answer struct {
			code string
			end  []byte
		}
		code := make(chan answer, 1)
		go func() {
			defer server.Close()
			b.ServePeerStream(server, "a", from, vm, port, e2e, endorsement, func(c string, end []byte) error { code <- answer{c, end}; return nil })
		}()
		select {
		case ans := <-code:
			if ans.code != proto.CodeOK {
				client.Close()
				return nil, ans.code, nil, errors.New("refused: " + ans.code)
			}
			return client, proto.CodeOK, ans.end, nil
		case <-time.After(3 * time.Second):
			client.Close()
			return nil, proto.CodeConnectFailed, nil, errors.New("timeout")
		}
	}
	return a, app, headers
}

func askRemote(t *testing.T, a *Router, app *VM, name string, port int) (string, net.Conn) {
	t.Helper()
	rep, c := askRemoteReply(t, a, app, name, port)
	return rep.Code, c
}

func askRemoteReply(t *testing.T, a *Router, app *VM, name string, port int) (proto.ConnectReply, net.Conn) {
	t.Helper()
	guest, host := net.Pipe()
	go a.Handle(host, app)
	guest.SetDeadline(time.Now().Add(3 * time.Second))
	if err := proto.Write(guest, proto.TypeConnectRequest, proto.ConnectRequest{VM: name, Port: port}); err != nil {
		t.Fatal(err)
	}
	var rep proto.ConnectReply
	if err := proto.Read(guest, proto.TypeConnectReply, &rep); err != nil {
		t.Fatal(err)
	}
	return rep, guest
}

func TestRemoteRouteAllowed(t *testing.T) {
	a, app := twoHosts(t, remoteCallee)
	code, c := askRemote(t, a, app, "web.b", 80)
	defer c.Close()
	if code != proto.CodeOK {
		t.Fatalf("code %s", code)
	}
	c.Write([]byte("ping"))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo %q %v", buf, err)
	}
}

func TestRemoteRouteRefusals(t *testing.T) {
	noListen := `{"version":1,"name":"web","image":{"min_tier":"native"},
 "resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},
 "network":{"end_to_end":"off_insecure","listen":[{"port":80,"from":["a/other"]}]}}`
	e2eOn := `{"version":1,"name":"web","image":{"min_tier":"native"},
 "resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},
 "network":{"listen":[{"port":80,"from":["a/app"]}]}}`
	for name, tc := range map[string]struct {
		callee string
		vm     string
		port   int
	}{
		"caller has no such route":          {remoteCallee, "db.b", 80},
		"wrong port":                        {remoteCallee, "web.b", 81},
		"wrong peer":                        {remoteCallee, "web.c", 80},
		"callee does not listen":            {noListen, "web.b", 80},
		"only the callee has end-to-end on": {e2eOn, "web.b", 80},
	} {
		t.Run(name, func(t *testing.T) {
			a, app := twoHosts(t, tc.callee)
			code, c := askRemote(t, a, app, tc.vm, tc.port)
			c.Close()
			if code != proto.CodeDenied {
				t.Fatalf("code %s, want denied", code)
			}
		})
	}
}

func TestRemoteRefusedWithoutPeers(t *testing.T) {
	a, app := twoHosts(t, remoteCallee)
	a.DialPeer = nil
	code, c := askRemote(t, a, app, "web.b", 80)
	c.Close()
	if code != proto.CodeDenied {
		t.Fatalf("code %s", code)
	}
}

func TestRemoteStreamCutWhenPolicyChanges(t *testing.T) {
	a, app := twoHosts(t, remoteCallee)
	code, c := askRemote(t, a, app, "web.b", 80)
	defer c.Close()
	if code != proto.CodeOK {
		t.Fatalf("code %s", code)
	}
	app.SetPolicy(mustPolicy(t, `{"version":1,"name":"app","image":{"min_tier":"native"},
 "resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},"network":{}}`))
	if n := a.Revalidate(); n != 1 {
		t.Fatalf("revalidate cut %d streams", n)
	}
}

const remoteCalleeE2E = `{"version":1,"name":"web","image":{"min_tier":"native"},
 "resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},
 "network":{"listen":[{"port":80,"from":["a/app"]}]}}`

func TestRemoteEndToEndCarriesVouchersBothWays(t *testing.T) {
	a, app, headers := twoHostsE2E(t, remoteCalleeE2E, true)
	rep, c := askRemoteReply(t, a, app, "web.b", 80)
	defer c.Close()
	if rep.Code != proto.CodeOK {
		t.Fatalf("code %s", rep.Code)
	}
	// The caller's agent gets the certificate its own helper made from the
	// other host's statement about web.
	if string(rep.Cross) != "cross:b:endorse:web-for-a" {
		t.Errorf("caller got %q", rep.Cross)
	}
	// The called VM's agent gets the one its helper made from this host's
	// statement about app, and sees the caller as app.a.
	select {
	case hdr := <-headers:
		if string(hdr.Cross) != "cross:a:endorse:app-for-b" {
			t.Errorf("callee got %q", hdr.Cross)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no inbound header")
	}
}

func TestRemoteEndToEndMustMatchOnBothVMs(t *testing.T) {
	// The caller has it on and the callee off, and the other way round.
	a, app, _ := twoHostsE2E(t, remoteCallee, true)
	if code, c := askRemote(t, a, app, "web.b", 80); code != proto.CodeDenied {
		t.Errorf("caller on, callee off: %s", code)
	} else {
		c.Close()
	}
	a, app, _ = twoHostsE2E(t, remoteCalleeE2E, false)
	if code, c := askRemote(t, a, app, "web.b", 80); code != proto.CodeDenied {
		t.Errorf("caller off, callee on: %s", code)
	} else {
		c.Close()
	}
}

func TestRemoteEndToEndRefusedWhenAHelperWillNotVouch(t *testing.T) {
	// This host's helper refuses to endorse the caller.
	a, app, _ := twoHostsE2E(t, remoteCalleeE2E, true)
	a.EndorseVM = func(string, string) ([]byte, error) { return nil, errors.New("no") }
	if code, c := askRemote(t, a, app, "web.b", 80); code == proto.CodeOK {
		t.Error("connected although the helper would not endorse")
	} else {
		c.Close()
	}
	// This host's helper will not vouch for the other VM's key: the stream is
	// not handed to the guest without a certificate.
	a, app, _ = twoHostsE2E(t, remoteCalleeE2E, true)
	a.CrossCert = func(string, []byte) ([]byte, error) { return nil, errors.New("not paired") }
	if code, c := askRemote(t, a, app, "web.b", 80); code == proto.CodeOK {
		t.Error("connected although the helper would not vouch")
	} else {
		c.Close()
	}
	// Neither router can make the certificates itself.
	a, app, _ = twoHostsE2E(t, remoteCalleeE2E, true)
	a.EndorseVM, a.CrossCert = nil, nil
	if code, c := askRemote(t, a, app, "web.b", 80); code != proto.CodeDenied {
		t.Errorf("without helper hooks: %s", code)
	} else {
		c.Close()
	}
}

func TestRemoteStreamsFromOnePeerAreCapped(t *testing.T) {
	r := New(registry{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.MaxPerPeer = 2
	first, second, third := r.acquirePeer("b"), r.acquirePeer("b"), r.acquirePeer("b")
	if !first || !second || third {
		t.Fatal("a peer could hold more than its share")
	}
	if !r.acquirePeer("c") {
		t.Fatal("one peer used up another's share")
	}
	r.releasePeer("b")
	if !r.acquirePeer("b") {
		t.Fatal("a closed stream did not give its place back")
	}
}

func TestRefusedRemoteStreamIsAuditedOncePerBurst(t *testing.T) {
	var buf bytes.Buffer
	r := New(registry{}, slog.New(slog.NewTextHandler(&buf, nil)))
	for i := 0; i < 5; i++ {
		r.auditRefusedRemote("a", "app", "web", 80, "not allowed by policy")
	}
	r.auditRefusedRemote("a", "app", "db", 80, "not allowed by policy")
	if n := strings.Count(buf.String(), "remote stream refused"); n != 2 {
		t.Fatalf("%d audit lines, want 2:\n%s", n, buf.String())
	}
	if !strings.Contains(buf.String(), "audit=true") {
		t.Error("the line is not marked as audit")
	}
}

func TestRemoteTrafficHonorsEitherLocalOwnerNetworkHold(t *testing.T) {
	for _, incoming := range []bool{false, true} {
		t.Run(map[bool]string{false: "outgoing", true: "incoming"}[incoming], func(t *testing.T) {
			var b *Router
			a, app, _ := twoHostsE2E(t, remoteCallee, false, func(r *Router) { b = r })
			controlled := a
			app.Owner = 1000
			if incoming {
				controlled = b
				web, _ := b.VMs.ByName("web")
				web.Owner = 1000
			}
			var held atomic.Bool
			controlled.TrafficBlocked = func(uid int) bool { return uid == 1000 && held.Load() }
			code, c := askRemote(t, a, app, "web.b", 80)
			defer c.Close()
			if code != proto.CodeOK {
				t.Fatal("initial connection refused", code)
			}
			c.Write([]byte("probe"))
			buf := make([]byte, 5)
			if _, err := io.ReadFull(c, buf); err != nil {
				t.Fatal(err)
			}
			held.Store(true)
			if controlled.CutBlocked() == 0 {
				t.Fatal("remote stream escaped owner hold")
			}
			if _, err := c.Read(buf); err == nil {
				t.Fatal("held stream remained open")
			}
			code, next := askRemote(t, a, app, "web.b", 80)
			next.Close()
			if code != proto.CodeDenied {
				t.Fatal("new remote stream escaped owner hold", code)
			}
		})
	}
}
