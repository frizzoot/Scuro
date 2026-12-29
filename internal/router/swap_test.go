package router

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"scuro/internal/policy"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"scuro/internal/credential"
	"scuro/internal/proto"
)

const swapPolicy = `{"version":1,"name":"ro","image":{"min_tier":"native"},
 "resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},
 "network":{"egress":[
   {"host":"example.com","ports":[443],"access":"full"},
   {"host":"*","ports":[443],"access":"read_only"}],
  "secrets":[
   {"name":"gh","env":"GH_TOKEN","hosts":["example.com"],"header":"Authorization","format":"Bearer {secret}"},
   {"name":"key","env":"API_KEY","hosts":["example.com"],"header":"X-Api-Key"}],
  "connect_rate":{"per_second":100,"burst":100},"inspect_requests_per_minute":6000}}`

type fakeSecrets struct {
	vals  map[string]string
	owner int
	kind  credential.Kind
}

func (f fakeSecrets) ResolveBasic(string, int) (credential.BasicAuth, error) {
	return credential.BasicAuth{}, errors.New("HTTP Basic record unavailable")
}

func (f fakeSecrets) ResolveHeader(name string, owner int, expected credential.Kind) (string, error) {
	v, ok := f.vals[name]
	if !ok {
		return "", errors.New("no such secret")
	}
	if owner != f.owner {
		return "", errors.New("not yours")
	}
	kind := f.kind
	if kind == "" {
		kind = credential.Opaque
	}
	if expected != "" && expected != kind {
		return "", errors.New("wrong credential type")
	}
	return v, nil
}

func TestTypedSecretSwapRequirementAndRuntimeRefusal(t *testing.T) {
	h := newSwap(t)
	h.vm.Policy.Network.Secrets[0].Type = credential.APIKey
	h.r.Secrets = fakeSecrets{vals: map[string]string{"gh": "DUMMY-TYPED", "key": "DUMMY-OTHER"}, owner: 1005, kind: credential.APIKey}
	ph := h.vm.Placeholders()
	c, br := h.guestTo(t, "example.com")
	defer c.Close()
	resp := send(t, c, br, fmt.Sprintf("GET / HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer %s\r\n\r\n", ph[0]))
	if resp.StatusCode != 200 {
		t.Fatal(resp.Status)
	}
	body(resp)
	if h.lastReq.Load().Header.Get("Authorization") != "Bearer DUMMY-TYPED" {
		t.Fatal("typed scalar was not swapped")
	}
	// Same name, incompatible type: fail on the next request, even after start.
	h.r.Secrets = fakeSecrets{vals: map[string]string{"gh": "DUMMY-TYPED"}, owner: 1005}
	resp = send(t, c, br, fmt.Sprintf("GET / HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer %s\r\n\r\n", ph[0]))
	if resp.StatusCode != 403 {
		t.Fatal("type mismatch was not refused")
	}
	body(resp)
}

func newSwap(t *testing.T) *roHarness {
	h := newROWith(t, swapPolicy)
	h.r.Secrets = fakeSecrets{vals: map[string]string{"gh": "REAL-GH-TOKEN", "key": "REAL-KEY"}, owner: 1005}
	return h
}

func (h *roHarness) guestTo(t *testing.T, host string) (net.Conn, *bufio.Reader) {
	t.Helper()
	h.r.UpstreamTLS.InsecureSkipVerify = true // test servers have one certificate; names are checked elsewhere
	c, err := h.tlsGuest(t, host, host)
	if err != nil {
		t.Fatal(err)
	}
	return c, bufio.NewReader(c)
}

func TestSwapHeaders(t *testing.T) {
	h := newSwap(t)
	ph := h.vm.Placeholders()
	c, br := h.guestTo(t, "example.com")
	resp := send(t, c, br, fmt.Sprintf("GET / HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer %s\r\nX-Api-Key: %s\r\n\r\n", ph[0], ph[1]))
	if resp.StatusCode != 200 {
		t.Fatalf("status %s", resp.Status)
	}
	body(resp)
	got := h.lastReq.Load()
	if got.Header.Get("Authorization") != "Bearer REAL-GH-TOKEN" || got.Header.Get("X-Api-Key") != "REAL-KEY" {
		t.Errorf("server saw %q and %q", got.Header.Get("Authorization"), got.Header.Get("X-Api-Key"))
	}
	// A bare placeholder in a format rule's header becomes the formatted value.
	resp = send(t, c, br, fmt.Sprintf("GET / HTTP/1.1\r\nHost: example.com\r\nAuthorization: %s\r\n\r\n", ph[0]))
	body(resp)
	if got := h.lastReq.Load().Header.Get("Authorization"); got != "Bearer REAL-GH-TOKEN" {
		t.Errorf("format: server saw %q", got)
	}
	// No placeholder, no swap: the request goes through untouched.
	resp = send(t, c, br, "GET / HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer mine\r\n\r\n")
	body(resp)
	if got := h.lastReq.Load().Header.Get("Authorization"); got != "Bearer mine" {
		t.Errorf("untouched header became %q", got)
	}
}

func TestSwapAllowsPostOnFullRule(t *testing.T) {
	h := newSwap(t)
	ph := h.vm.Placeholders()
	c, br := h.guestTo(t, "example.com")
	resp := send(t, c, br, fmt.Sprintf("POST /up HTTP/1.1\r\nHost: example.com\r\nX-Api-Key: %s\r\nContent-Length: 5\r\n\r\nhello", ph[1]))
	if resp.StatusCode != 200 {
		t.Fatalf("POST on a full rule: %s", resp.Status)
	}
	body(resp)
	if h.lastBody.Load() != "hello" || h.lastReq.Load().Header.Get("X-Api-Key") != "REAL-KEY" {
		t.Errorf("body %q key %q", h.lastBody.Load(), h.lastReq.Load().Header.Get("X-Api-Key"))
	}
	// Still no protocol upgrades.
	c2, br2 := h.guestTo(t, "example.com")
	resp = send(t, c2, br2, "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	if resp.StatusCode != 403 {
		t.Errorf("upgrade: %s", resp.Status)
	}
}

func TestSwapRefusals(t *testing.T) {
	cases := map[string]struct{ host, raw string }{
		"wrong host":            {"other.test", "GET / HTTP/1.1\r\nHost: other.test\r\nAuthorization: Bearer PH0\r\n\r\n"},
		"in the URL":            {"example.com", "GET /?t=PH1 HTTP/1.1\r\nHost: example.com\r\n\r\n"},
		"wrong header":          {"example.com", "GET / HTTP/1.1\r\nHost: example.com\r\nX-Other: PH1\r\n\r\n"},
		"other secret's header": {"example.com", "GET / HTTP/1.1\r\nHost: example.com\r\nX-Api-Key: PH0\r\n\r\n"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			h := newSwap(t)
			ph := h.vm.Placeholders()
			raw := strings.NewReplacer("PH0", ph[0], "PH1", ph[1]).Replace(c.raw)
			g, br := h.guestTo(t, c.host)
			resp := send(t, g, br, raw)
			if resp.StatusCode != 403 {
				t.Errorf("status %s, want 403", resp.Status)
			}
			if h.hits.Load() != 0 {
				t.Error("the placeholder reached a server")
			}
		})
	}
}

func TestSwapSecretUnavailable(t *testing.T) {
	for name, store := range map[string]SecretStore{
		"missing":     fakeSecrets{vals: map[string]string{}, owner: 1005},
		"wrong owner": fakeSecrets{vals: map[string]string{"gh": "x", "key": "y"}, owner: 1},
		"no store":    nil,
	} {
		t.Run(name, func(t *testing.T) {
			h := newSwap(t)
			h.r.Secrets = store
			ph := h.vm.Placeholders()
			c, br := h.guestTo(t, "example.com")
			resp := send(t, c, br, fmt.Sprintf("GET / HTTP/1.1\r\nHost: example.com\r\nX-Api-Key: %s\r\n\r\n", ph[1]))
			if resp.StatusCode != 403 || h.hits.Load() != 0 {
				t.Errorf("status %s, upstream hits %d: the placeholder must never go through", resp.Status, h.hits.Load())
			}
		})
	}
}

func TestSwapPlaceholdersAreRandomAndPerVM(t *testing.T) {
	a, b := newSwap(t), newSwap(t)
	pa, pb := a.vm.Placeholders(), b.vm.Placeholders()
	if len(pa) != 2 || pa[0] == pa[1] || pa[0] == pb[0] || len(pa[0]) < 30 {
		t.Errorf("placeholders %v %v", pa, pb)
	}
}

func TestSwapEnvInCAReply(t *testing.T) {
	h := newSwap(t)
	c, rt := net.Pipe()
	go h.r.Handle(rt, h.vm)
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	proto.Write(c, proto.TypeConnectRequest, proto.ConnectRequest{CA: true})
	var rep proto.CAReply
	if err := proto.Read(c, proto.TypeCAReply, &rep); err != nil || rep.Code != proto.CodeOK {
		t.Fatalf("%+v %v", rep, err)
	}
	ph := h.vm.Placeholders()
	want := []string{"GH_TOKEN=" + ph[0], "API_KEY=" + ph[1]}
	if strings.Join(rep.Env, " ") != strings.Join(want, " ") {
		t.Errorf("env %v, want %v", rep.Env, want)
	}
	for _, e := range rep.Env {
		if strings.Contains(e, "REAL") {
			t.Error("a real secret reached the guest")
		}
	}
}

func TestSwapHostNeedsInspection(t *testing.T) {
	h := newSwap(t)
	h.r.NoInspect = true
	if _, code := h.open(t, "example.com", 443); code != proto.CodeDenied {
		t.Errorf("secret host with -no-inspect: %s", code)
	}
}

func TestSwapEchoIsScrubbed(t *testing.T) {
	h := newSwap(t)
	ph := h.vm.Placeholders()
	c, br := h.guestTo(t, "example.com")
	resp := send(t, c, br, fmt.Sprintf("GET /echo HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer %s\r\n\r\n", ph[0]))
	if resp.StatusCode != 200 {
		t.Fatal(resp.Status)
	}
	b := body(resp)
	if strings.Contains(b, "REAL-GH-TOKEN") || strings.Contains(resp.Header.Get("X-Echo"), "REAL-GH-TOKEN") {
		t.Fatal("the real secret reached the guest in the response")
	}
	if !strings.HasSuffix(b, "you sent Bearer "+ph[0]+" ok") || resp.Header.Get("X-Echo") != "Bearer "+ph[0] {
		t.Errorf("echo not replaced by the placeholder: %q / %q", b[len(b)-80:], resp.Header.Get("X-Echo"))
	}
	// The stream is still usable afterwards.
	resp = send(t, c, br, "GET /after HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if body(resp) != "hello /after" {
		t.Error("stream broken after a scrubbed response")
	}
}

func TestGuestSecretsVMSwapAndVerify(t *testing.T) {
	h := newSwap(t)
	h.vm.Policy.Network.Secrets = []policy.SecretRule{
		{Name: "gh", Env: "LLM_TOKEN", Hosts: []string{"srv.scuro"}, Header: "Authorization", Format: "Bearer {secret}"},
		{Name: "key", Env: "LLAMA_API_KEY", Verify: true},
	}
	env, swaps, err := h.r.GuestSecrets(h.vm)
	if err != nil {
		t.Fatal(err)
	}
	ph := h.vm.Placeholders()[0]
	if env[0] != "LLM_TOKEN="+ph || env[1] != "LLAMA_API_KEY=REAL-KEY" {
		t.Errorf("env %v", env)
	}
	if strings.Contains(strings.Join(env[:1], ""), "REAL") {
		t.Error("real value in a swap placeholder entry")
	}
	if len(swaps) != 1 || string(swaps[0].Value) != "REAL-GH-TOKEN" || swaps[0].Placeholder != ph {
		t.Errorf("swaps %+v", swaps)
	}
	h.r.Secrets = fakeSecrets{vals: map[string]string{}, owner: 1005}
	if _, _, err := h.r.GuestSecrets(h.vm); err == nil {
		t.Error("missing secret accepted")
	}
}

// Only the router knows which variable has a placeholder, because a real value can look
// the same. It says so only to an agent that asks: an older one refuses the field.
func TestCAReplyNamesPlaceholders(t *testing.T) {
	for _, ask := range []bool{true, false} {
		h := newSwap(t)
		h.vm.Policy.Network.Secrets = []policy.SecretRule{
			{Name: "gh", Env: "WEB", Hosts: []string{"example.com"}, Header: "Authorization"},
			{Name: "gh", Env: "LLM", Hosts: []string{"srv.scuro"}, Header: "Authorization"},
			{Name: "key", Env: "OWN", Verify: true},
		}
		h.r.Secrets = fakeSecrets{vals: map[string]string{"gh": "x", "key": "scuro-0123456789abcdef0123456789abcdef"}, owner: 1005}
		a, b := net.Pipe()
		go h.r.serveCA(b, h.vm, proto.ConnectRequest{CA: true, NamePlaceholders: ask})
		var rep proto.CAReply
		if err := proto.Read(a, proto.TypeCAReply, &rep); err != nil || rep.Code != proto.CodeOK {
			t.Fatalf("%+v, %v", rep, err)
		}
		want := ""
		if ask {
			want = "WEB LLM"
		}
		if got := strings.Join(rep.Placeholders, " "); got != want || len(rep.Env) != 3 {
			t.Errorf("asked %v: names %q, want %q, %d variables", ask, got, want, len(rep.Env))
		}
	}
}

func TestSwapRefusesSecretInHeaderName(t *testing.T) {
	h := newSwap(t)
	ph := h.vm.Placeholders()
	c, br := h.guestTo(t, "example.com")
	resp := send(t, c, br, fmt.Sprintf("GET /echo-name HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer %s\r\n\r\n", ph[0]))
	b := body(resp)
	if got := h.lastReq.Load().Header.Get("Authorization"); got != "Bearer REAL-GH-TOKEN" {
		t.Fatalf("the server saw %q", got)
	}
	if resp.StatusCode != 502 {
		t.Errorf("status %d", resp.StatusCode)
	}
	if all := strings.ToUpper(fmt.Sprint(resp.Header, b)); strings.Contains(all, "REAL-GH-TOKEN") {
		t.Fatalf("the secret reached the guest: %s", all)
	}
}

func TestSwapRefusesHiddenEncoding(t *testing.T) {
	for _, query := range []string{"enc=identity&enc=gzip", "enc=identity,gzip"} {
		h := newSwap(t)
		ph := h.vm.Placeholders()
		c, br := h.guestTo(t, "example.com")
		resp := send(t, c, br, fmt.Sprintf("GET /echo-gzip?%s HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer %s\r\n\r\n", query, ph[0]))
		b := body(resp)
		if got := h.lastReq.Load().Header.Get("Authorization"); got != "Bearer REAL-GH-TOKEN" {
			t.Fatalf("%s: the server saw %q", query, got)
		}
		if resp.StatusCode != 502 || len(resp.Header.Values("Content-Encoding")) != 0 || b != "Bad Gateway\n" {
			t.Errorf("%s: the guest got %d %v %q", query, resp.StatusCode, resp.Header, b)
		}
	}
	// Even without sending the placeholder on this connection, the router asked
	// this secret host for identity encoding, so a compressed reply is refused.
	h := newSwap(t)
	c, br := h.guestTo(t, "example.com")
	resp := send(t, c, br, "GET /echo-gzip?enc=gzip HTTP/1.1\r\nHost: example.com\r\n\r\n")
	b := body(resp)
	if resp.StatusCode != 502 || len(resp.Header.Values("Content-Encoding")) != 0 || b != "Bad Gateway\n" {
		t.Errorf("same-host unsent compressed reply: %d %v %q", resp.StatusCode, resp.Header, b)
	}
}

// countedSecrets counts the reads of the secrets behind it.
type countedSecrets struct {
	fakeSecrets
	reads *atomic.Int32
}

func (c countedSecrets) ResolveHeader(name string, owner int, kind credential.Kind) (string, error) {
	c.reads.Add(1)
	return c.fakeSecrets.ResolveHeader(name, owner, kind)
}

func (c countedSecrets) ResolveBasic(name string, owner int) (credential.BasicAuth, error) {
	c.reads.Add(1)
	return c.fakeSecrets.ResolveBasic(name, owner)
}

// The refusal comes before any secret is read.
func TestSwapRefusesNetworkPathTarget(t *testing.T) {
	for _, target := range []string{"//other.scuro/", "/%2f%2fother.scuro/", "/%2F%2Fother.scuro/", "/\uff0f\uff0fother.scuro/",
		"/%EF%BC%8F%EF%BC%8Fother.scuro/", "/%EF%BC%8Fother.scuro/", "/%C0%AFother.scuro/", "http://other.scuro/"} {
		h := newSwap(t)
		var reads atomic.Int32
		h.r.Secrets = countedSecrets{h.r.Secrets.(fakeSecrets), &reads}
		c, br := h.guestTo(t, "example.com")
		resp := send(t, c, br, fmt.Sprintf("GET %s HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer %s\r\n\r\n", target, h.vm.Placeholders()[0]))
		if body(resp); resp.StatusCode != 403 || h.hits.Load() != 0 || reads.Load() != 0 {
			t.Errorf("%s: status %d, %d requests reached the server, %d reads of a secret", target, resp.StatusCode, h.hits.Load(), reads.Load())
		}
	}
}

// say asks the server on c for a response with text in it.
func say(t *testing.T, c net.Conn, br *bufio.Reader, text, fields string) string {
	t.Helper()
	resp := send(t, c, br, "GET /say?text="+text+" HTTP/1.1\r\nHost: example.com\r\n"+fields+"\r\n")
	if resp.StatusCode != 200 {
		t.Fatal(resp.Status)
	}
	return body(resp)
}

// The server may answer a request without a placeholder with the value of an
// earlier one, even after the secret has changed.
func TestSwapScrubsEarlierValues(t *testing.T) {
	h := newSwap(t)
	ph := h.vm.Placeholders()[0]
	c, br := h.guestTo(t, "example.com")
	say(t, c, br, "x", "Authorization: Bearer "+ph+"\r\n")
	if got := say(t, c, br, "REAL-GH-TOKEN", ""); got != ph {
		t.Errorf("a later response: %q", got)
	}
	h.r.Secrets = fakeSecrets{vals: map[string]string{"gh": "NEW-TOKEN", "key": "REAL-KEY"}, owner: 1005}
	if got := say(t, c, br, "REAL-GH-TOKEN", ""); got != ph {
		t.Errorf("after a change of the secret: %q", got)
	}
	// A new connection has carried nothing, and the VM's rules still count.
	c, br = h.guestTo(t, "example.com")
	if got := say(t, c, br, "REAL-KEY", ""); got != "********" {
		t.Errorf("a new connection: %q", got)
	}
}

// ownedSecrets holds the secrets of several users.
type ownedSecrets map[int]fakeSecrets

func (o ownedSecrets) ResolveHeader(name string, owner int, kind credential.Kind) (string, error) {
	return o[owner].ResolveHeader(name, owner, kind)
}
func (o ownedSecrets) ResolveBasic(name string, owner int) (credential.BasicAuth, error) {
	return o[owner].ResolveBasic(name, owner)
}

func TestSwapScrubsValuesOfOtherVMs(t *testing.T) {
	const long, short = "REAL-B-0123456789", "short-secret"
	for name, doc := range map[string]string{"with its own credential": swapPolicy, "read only": roPolicy} {
		t.Run(name, func(t *testing.T) {
			h := newROWith(t, doc)
			other := strings.ReplaceAll(swapPolicy, `"name":"ro"`, `"name":"b"`)
			h.r.VMs.(registry)["b"] = &VM{Name: "b", CID: 4, Owner: 2000, Policy: mustPolicy(t, other)}
			h.r.Secrets = ownedSecrets{
				1005: {vals: map[string]string{"gh": "REAL-GH-TOKEN", "key": "REAL-KEY"}, owner: 1005},
				2000: {vals: map[string]string{"gh": long, "key": short}, owner: 2000},
			}
			c, br := h.guestTo(t, "example.com")
			if got := say(t, c, br, long, ""); got != strings.Repeat("*", len(long)) {
				t.Errorf("the secret of another VM: %q", got)
			}
			// A short one must not answer guesses.
			if got := say(t, c, br, short, ""); got != short {
				t.Errorf("a short secret of another VM: %q", got)
			}
			// A stopped VM's secrets no longer count.
			delete(h.r.VMs.(registry), "b")
			if got := say(t, c, br, long, ""); got != long {
				t.Errorf("after the other VM stopped: %q", got)
			}
		})
	}
}
