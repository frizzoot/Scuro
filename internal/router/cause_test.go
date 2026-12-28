package router

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"scuro/internal/proto"
)

// waitDenials waits until vm has n refusals, newest first. An inspected stream
// notes them after the guest has its answer.
func waitDenials(t *testing.T, vm *VM, n int) []Denial {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		d := vm.Denials()
		if len(d) == n {
			return d
		}
		if len(d) > n || time.Now().After(end) {
			t.Fatalf("got %d refusals, want %d: %+v", len(d), n, d)
		}
	}
}

func waitOpened(t *testing.T, vm *VM) {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); vm.LastStream().Cause != Opened; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the stream was not noted as opened")
		}
	}
}

func TestCausesOfConnections(t *testing.T) {
	web := func(host string, port int) proto.ConnectRequest {
		return proto.ConnectRequest{Host: host, Port: port}
	}
	for name, c := range map[string]struct {
		req  proto.ConnectRequest
		set  func(*harness)
		want Cause
	}{
		"opened":          {web("api.example.com", 443), nil, Opened},
		"no rule":         {web("evil.com", 443), nil, NoRule},
		"wildcard apex":   {web("cdn.example.net", 443), nil, NoRule},
		"port":            {web("api.example.com", 80), nil, PortNotInRule},
		"wildcard port":   {web("img.cdn.example.net", 80), nil, PortNotInRule},
		"address":         {web("9.9.9.9", 443), nil, AddressNotAllowed},
		"address port":    {web("8.8.8.8", 80), nil, AddressNotAllowed},
		"invalid name":    {web("a..example.com", 443), nil, NameNotAllowed},
		"port blocked":    {web("api.example.com", 53), nil, PortBlocked},
		"private address": {web("rebind.example.org", 443), nil, ResolvesToBlockedAddress},
		"unknown name":    {web("gone.cdn.example.net", 443), nil, NameNotFound},
		"host service":    {web("host.scuro", 8080), nil, NoRule},
		"no port":         {web("api.example.com", 0), nil, Malformed},
		"route":           {proto.ConnectRequest{VM: "ghost", Port: 8000}, nil, RouteNotAllowed},
		"no connection": {web("api.example.com", 443), func(h *harness) {
			h.r.DialTCP = func(context.Context, netip.AddrPort) (net.Conn, error) { return nil, errors.New("refused") }
		}, ConnectFailed},
		"blocked": {web("api.example.com", 443), func(h *harness) {
			h.r.TrafficBlocked = func(int) bool { return true }
		}, NetworkingBlocked},
		"too many": {web("api.example.com", 443), func(h *harness) { h.r.MaxOpenPerVM = -1 }, TooManyStreams},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			if c.set != nil {
				c.set(h)
			}
			vm := h.vms["agent"]
			if c.want == TooManyStreams {
				// The router answers before it reads the request.
				guest, host := net.Pipe()
				defer guest.Close()
				go h.r.Handle(host, vm)
				guest.SetDeadline(time.Now().Add(3 * time.Second))
				var rep proto.ConnectReply
				if err := proto.Read(guest, proto.TypeConnectReply, &rep); err != nil {
					t.Fatal(err)
				}
			} else {
				h.do(t, "agent", c.req)
			}
			if c.want == Opened {
				waitOpened(t, vm)
				waitDenials(t, vm, 0)
				return
			}
			d := waitDenials(t, vm, 1)[0]
			if d.Cause != c.want || d.Reason != c.want.operatorText() {
				t.Errorf("got %s (%q), want %s", d.Cause, d.Reason, c.want)
			}
			if !vm.LastStream().At.IsZero() {
				t.Error("a refusal counts as an opened stream")
			}
		})
	}
}

func TestCausesOfLimits(t *testing.T) {
	h := newRO(t)
	h.r.NoInspect = true
	h.open(t, "example.com", 443)
	if d := waitDenials(t, h.vm, 1)[0]; d.Cause != InspectionOff {
		t.Errorf("got %s", d.Cause)
	}

	h = newROWith(t, `{"version":1,"name":"ro","image":{"min_tier":"native"},
 "resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},
 "network":{"egress":[{"host":"*","ports":[443],"access":"read_only"}],
  "connect_rate":{"per_second":1,"burst":1}}}`)
	h.open(t, "nowhere.test", 443)
	h.open(t, "nowhere.test", 443)
	if d := waitDenials(t, h.vm, 2); d[0].Cause != RateLimited || d[1].Cause != NameNotFound {
		t.Errorf("got %s, %s", d[0].Cause, d[1].Cause)
	}
}

// An inspected stream is open only when both TLS sessions work.
func TestCausesOfTLS(t *testing.T) {
	t.Run("site", func(t *testing.T) {
		h := newRO(t)
		h.r.UpstreamTLS = &tls.Config{RootCAs: x509.NewCertPool()}
		if _, err := h.tlsGuest(t, "example.com", "example.com"); err == nil {
			t.Fatal("handshake passed")
		}
		if d := waitDenials(t, h.vm, 1)[0]; d.Cause != SiteTLSFailed || d.Dest != "example.com:443" || d.Kind != "egress" {
			t.Errorf("got %+v", d)
		}
		if !h.vm.LastStream().At.IsZero() {
			t.Error("noted as opened")
		}
	})
	t.Run("guest", func(t *testing.T) {
		h := newRO(t)
		// A real connection: with net.Pipe the alert of the client waits for
		// the rest of the server's handshake.
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		go func() {
			if c, err := l.Accept(); err == nil {
				h.r.Handle(c, h.vm)
			}
		}()
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		proto.Write(c, proto.TypeConnectRequest, proto.ConnectRequest{Host: "example.com", Port: 443})
		var rep proto.ConnectReply
		if err := proto.Read(c, proto.TypeConnectReply, &rep); err != nil || rep.Code != proto.CodeOK {
			t.Fatal(rep, err)
		}
		tc := tls.Client(c, &tls.Config{RootCAs: x509.NewCertPool(), ServerName: "example.com"})
		if tc.Handshake() == nil {
			t.Fatal("handshake passed")
		}
		c.Close()
		if d := waitDenials(t, h.vm, 1)[0]; d.Cause != GuestTLSFailed {
			t.Errorf("got %+v", d)
		}
		if !h.vm.LastStream().At.IsZero() {
			t.Error("noted as opened")
		}
	})
	t.Run("silent guest", func(t *testing.T) {
		h := newRO(t)
		guest, router := net.Pipe()
		done := make(chan struct{})
		go func() { h.r.Handle(router, h.vm); close(done) }()
		proto.Write(guest, proto.TypeConnectRequest, proto.ConnectRequest{Host: "example.com", Port: 443})
		var rep proto.ConnectReply
		if err := proto.Read(guest, proto.TypeConnectReply, &rep); err != nil || rep.Code != proto.CodeOK {
			t.Fatal(rep, err)
		}
		guest.Close()
		<-done
		if len(h.vm.Denials()) != 0 || !h.vm.LastStream().At.IsZero() {
			t.Errorf("noted: %+v %+v", h.vm.Denials(), h.vm.LastStream())
		}
	})
	t.Run("cut by the router", func(t *testing.T) {
		h := newRO(t)
		h.r.noteTLSFailure(h.vm, &stream{host: "example.com", port: 443}, SiteTLSFailed, net.ErrClosed)
		waitDenials(t, h.vm, 0)
	})
}

func TestCausesOfRequests(t *testing.T) {
	for name, c := range map[string]struct {
		raw  string
		want Cause
	}{
		"method":    {"POST /x HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n", MethodNotAllowed},
		"body":      {"GET /x HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1\r\n\r\nx", RequestNotAllowed},
		"malformed": {"nonsense\r\n\r\n", RequestNotAllowed},
	} {
		t.Run(name, func(t *testing.T) {
			h := newRO(t)
			c1, err := h.tlsGuest(t, "example.com", "example.com")
			if err != nil {
				t.Fatal(err)
			}
			br := bufio.NewReader(c1)
			// One stream carries a good request and then a refused one.
			body(send(t, c1, br, "GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n"))
			waitOpened(t, h.vm)
			waitDenials(t, h.vm, 0)
			body(send(t, c1, br, c.raw))
			if d := waitDenials(t, h.vm, 1)[0]; d.Cause != c.want || d.Kind != "inspection" {
				t.Errorf("got %+v", d)
			}
		})
	}
	t.Run("plain HTTP", func(t *testing.T) {
		h := newRO(t)
		c, _ := h.open(t, "example.com", 80)
		body(send(t, c, bufio.NewReader(c), "GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n"))
		waitOpened(t, h.vm)
		waitDenials(t, h.vm, 0)
	})
	t.Run("limit", func(t *testing.T) {
		h := newRO(t)
		h.vm.Policy.Network.InspectRequestsPerMinute = 1
		c, err := h.tlsGuest(t, "example.com", "example.com")
		if err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(c)
		for range 11 { // the smallest burst is 10
			body(send(t, c, br, "GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n"))
		}
		if d := waitDenials(t, h.vm, 1)[0]; d.Cause != RequestLimit {
			t.Errorf("got %+v", d)
		}
	})
}

func TestEveryCauseHasKindAndText(t *testing.T) {
	for c, x := range causes {
		if x.kind == "" || x.text == "" || localTexts[c] != "" {
			t.Errorf("%s: %+v", c, x)
		}
	}
}
