package router

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"scuro/internal/policy"
	"scuro/internal/proto"
)

const hostSvcPolicy = `{"version":1,"name":"ro","image":{"min_tier":"native"},
 "resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},
 "network":{"egress":[{"host":"*","ports":[80,8080,8081],"access":"read_only"}],
  "host_services":[{"port":8080},{"port":8082,"address":"127.0.0.2"}],
  "secrets":[{"name":"llm","env":"LLM_KEY","hosts":["host.scuro"],"header":"Authorization","format":"Bearer {secret}"}],
  "connect_rate":{"per_second":100,"burst":100},"inspect_requests_per_minute":6000}}`

func newHostSvc(t *testing.T) (*roHarness, *[]netip.AddrPort) {
	h := newROWith(t, hostSvcPolicy)
	h.r.Secrets = fakeSecrets{vals: map[string]string{"llm": "REAL-LLM-KEY"}, owner: 1005}
	var mu sync.Mutex
	var dialed []netip.AddrPort
	h.r.DialHost = func(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
		mu.Lock()
		dialed = append(dialed, ap)
		mu.Unlock()
		return net.Dial("tcp", h.plainSrv.Listener.Addr().String())
	}
	h.r.DialTCP = func(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
		t.Errorf("host service went through the outside dialer: %s", ap)
		return nil, fmt.Errorf("no")
	}
	return h, &dialed
}

func TestHostServiceSwap(t *testing.T) {
	h, dialed := newHostSvc(t)
	ph := h.vm.Placeholders()[0]
	// Each request gets its own stream and its own connection to the service.
	do := func(raw string) *http.Response {
		c, code := h.open(t, "host.scuro", 8080)
		if code != proto.CodeOK {
			t.Fatalf("connect: %s", code)
		}
		return send(t, c, bufio.NewReader(c), raw)
	}
	resp := do(fmt.Sprintf("POST /v1/chat HTTP/1.1\r\nHost: host.scuro:8080\r\nAuthorization: Bearer %s\r\nContent-Length: 2\r\n\r\nhi", ph))
	if resp.StatusCode != 200 {
		t.Fatalf("status %s", resp.Status)
	}
	body(resp)
	if got := h.lastReq.Load().Header.Get("Authorization"); got != "Bearer REAL-LLM-KEY" {
		t.Errorf("server saw %q", got)
	}
	if h.lastBody.Load() != "hi" {
		t.Errorf("POST body %q: a host service is a full rule", h.lastBody.Load())
	}
	if len(*dialed) != 1 || (*dialed)[0] != netip.MustParseAddrPort("127.0.0.1:8080") {
		t.Errorf("dialed %v", *dialed)
	}
	if !h.lastReq.Load().Close {
		t.Error("the service was not asked to close the connection")
	}
	// A request body is not limited like a request head.
	big := strings.Repeat("x", 300<<10)
	resp = do(fmt.Sprintf("POST /v1/chat HTTP/1.1\r\nHost: host.scuro:8080\r\nContent-Length: %d\r\n\r\n%s", len(big), big))
	if resp.StatusCode != 200 {
		t.Fatalf("300 KiB body: %s", resp.Status)
	}
	body(resp)
	if got := h.lastBody.Load().(string); len(got) != len(big) {
		t.Errorf("server got %d body bytes, want %d", len(got), len(big))
	}
	// A program using a local port names the host as 127.0.0.1; the server
	// still gets the address it listens on.
	resp = do("GET /v1/models HTTP/1.1\r\nHost: 127.0.0.1:8081\r\n\r\n")
	if resp.StatusCode != 200 {
		t.Fatalf("Host 127.0.0.1: %s", resp.Status)
	}
	body(resp)
	if got := h.lastReq.Load().Host; got != "127.0.0.1:8080" {
		t.Errorf("server saw Host %q", got)
	}
	// The placeholder goes nowhere but its header.
	resp = do(fmt.Sprintf("GET /?k=%s HTTP/1.1\r\nHost: host.scuro:8080\r\n\r\n", ph))
	if resp.StatusCode != 403 {
		t.Errorf("placeholder in URL: %s", resp.Status)
	}
	if len(*dialed) != 4 {
		t.Errorf("dialed %d times, want one connection per stream", len(*dialed))
	}
}

func TestHostServiceAddressAndRefusals(t *testing.T) {
	h, dialed := newHostSvc(t)
	if _, code := h.open(t, "host.scuro", 8082); code != proto.CodeOK {
		t.Errorf("listed port with an address: %s", code)
	}
	if len(*dialed) != 1 || (*dialed)[0] != netip.MustParseAddrPort("127.0.0.2:8082") {
		t.Errorf("dialed %v", *dialed)
	}
	// Not listed, even though a read_only "*" rule covers the port.
	for _, port := range []int{8081, 80, 22} {
		if _, code := h.open(t, "host.scuro", port); code != proto.CodeDenied {
			t.Errorf("port %d: %s, want denied", port, code)
		}
	}
	// Spelling does not matter, and a VM name is not the host.
	if _, code := h.open(t, "HOST.scuro.", 8080); code != proto.CodeOK {
		t.Errorf("normalized name: %s", code)
	}
	if len(*dialed) != 2 {
		t.Errorf("dialed %v", *dialed)
	}
}

func TestHostServiceNeedsPolicyEntry(t *testing.T) {
	h := newROWith(t, roPolicy) // has a "*" read_only rule and no host_services
	h.r.DialHost = func(context.Context, netip.AddrPort) (net.Conn, error) {
		t.Error("dialed the host without a host_services entry")
		return nil, fmt.Errorf("no")
	}
	if _, code := h.open(t, "host.scuro", 80); code != proto.CodeDenied {
		t.Errorf("got %s", code)
	}
	if _, code := h.open(t, "127.0.0.1", 8080); code != proto.CodeDenied {
		t.Errorf("loopback literal: %s", code)
	}
}

func TestHostServiceNoInspect(t *testing.T) {
	h, _ := newHostSvc(t)
	h.r.NoInspect = true // the policy swaps a credential into host.scuro
	if _, code := h.open(t, "host.scuro", 8080); code != proto.CodeDenied {
		t.Errorf("got %s", code)
	}
}

func TestGuestSecretsHostIsRouterSwap(t *testing.T) {
	h, _ := newHostSvc(t)
	env, swaps, err := h.r.GuestSecrets(h.vm)
	if err != nil {
		t.Fatal(err)
	}
	if len(swaps) != 0 {
		t.Errorf("the real value was sent to the guest agent: %d swaps", len(swaps))
	}
	if len(env) != 1 || env[0] != "LLM_KEY="+h.vm.Placeholders()[0] {
		t.Errorf("env %v", env)
	}
}

func TestGuardedHostDialRefusesOutside(t *testing.T) {
	_, err := guardedHostDial(context.Background(), netip.MustParseAddrPort("93.184.216.34:80"))
	if err == nil {
		t.Fatal("dialed a public address as a host service")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c, err := guardedHostDial(context.Background(), netip.MustParseAddrPort(l.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

func TestHostServicePolicyKnown(t *testing.T) {
	p := mustPolicy(t, hostSvcPolicy)
	if len(p.Network.HostServices) != 2 || policy.HostDomain != "host.scuro" {
		t.Fatal("policy did not carry host_services")
	}
}

func TestCAReplyCarriesLocalPorts(t *testing.T) {
	h := newROWith(t, `{"version":1,"name":"ro","image":{"min_tier":"native"},
 "resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},
 "network":{"host_services":[{"port":8081}],"local_ports":[{"local":9000,"to":"host","port":8081}]}}`)
	guest, rt := net.Pipe()
	go h.r.Handle(rt, h.vm)
	defer guest.Close()
	guest.SetDeadline(time.Now().Add(5 * time.Second))
	if err := proto.Write(guest, proto.TypeConnectRequest, proto.ConnectRequest{CA: true}); err != nil {
		t.Fatal(err)
	}
	var rep proto.CAReply
	if err := proto.Read(guest, proto.TypeCAReply, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Code != proto.CodeOK || len(rep.Ports) != 1 || rep.Ports[0] != (proto.LocalPort{Local: 9000, VM: "host", Port: 8081}) {
		t.Errorf("%+v", rep)
	}
}
