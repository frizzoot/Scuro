package router

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"scuro/internal/proto"
)

const roPolicy = `{"version":1,"name":"ro","image":{"min_tier":"native"},
 "resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},
 "network":{"egress":[
   {"host":"*","ports":[80,443],"access":"read_only"},
   {"host":"full.example.com","ports":[443],"access":"full"}],
  "inspect_requests_per_minute":60,
  "connect_rate":{"per_second":100,"burst":100}}}`

type roHarness struct {
	r        *Router
	vm       *VM
	hits     atomic.Int32
	lastReq  atomic.Pointer[http.Request]
	lastBody atomic.Value // string
	tlsSrv   *httptest.Server
	plainSrv *httptest.Server
}

func newRO(t *testing.T) *roHarness { return newROWith(t, roPolicy) }

func newROWith(t *testing.T, doc string) *roHarness {
	h := &roHarness{}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.hits.Add(1)
		h.lastReq.Store(r)
		b, _ := io.ReadAll(r.Body)
		h.lastBody.Store(string(b))
		w.Header().Set("X-Seen", "yes")
		if r.URL.Path == "/echo" {
			// A debug endpoint that hands the credential back.
			w.Header().Set("X-Echo", r.Header.Get("Authorization"))
			io.WriteString(w, strings.Repeat("x", 40000)+"you sent "+r.Header.Get("Authorization")+" ok")
			return
		}
		if r.URL.Path == "/say" {
			// A server that knows a credential from an earlier request.
			io.WriteString(w, r.URL.Query().Get("text"))
			return
		}
		if r.URL.Path == "/echo-gzip" {
			// The query holds the Content-Encoding fields to send.
			w.Header()["Content-Encoding"] = r.URL.Query()["enc"]
			zw := gzip.NewWriter(w)
			io.WriteString(zw, r.Header.Get("Authorization"))
			zw.Close()
			return
		}
		if r.URL.Path == "/echo-name" {
			w.Header().Set(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), "1")
		}
		io.WriteString(w, "hello "+r.URL.Path)
	})
	h.tlsSrv = httptest.NewTLSServer(handler)
	h.plainSrv = httptest.NewServer(handler)
	t.Cleanup(h.tlsSrv.Close)
	t.Cleanup(h.plainSrv.Close)
	h.vm = &VM{Name: "ro", CID: 3, Owner: 1005, Policy: mustPolicy(t, doc)}
	h.r = New(registry{"ro": h.vm}, slogDiscard())
	h.r.Resolver = fakeResolver{
		"example.com":      {netip.MustParseAddr("93.184.216.34")},
		"full.example.com": {netip.MustParseAddr("93.184.216.35")},
		"other.test":       {netip.MustParseAddr("93.184.216.36")},
	}
	pool := x509.NewCertPool()
	pool.AddCert(h.tlsSrv.Certificate())
	h.r.UpstreamTLS = &tls.Config{RootCAs: pool}
	h.r.DialTCP = func(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
		if ap.Port() == 80 {
			return net.Dial("tcp", h.plainSrv.Listener.Addr().String())
		}
		return net.Dial("tcp", h.tlsSrv.Listener.Addr().String())
	}
	return h
}

// open connects as the VM; it returns the guest side and the reply code.
func (h *roHarness) open(t *testing.T, host string, port int) (net.Conn, string) {
	t.Helper()
	guest, router := net.Pipe()
	go h.r.Handle(router, h.vm)
	t.Cleanup(func() { guest.Close() })
	guest.SetDeadline(time.Now().Add(5 * time.Second))
	if err := proto.Write(guest, proto.TypeConnectRequest, proto.ConnectRequest{Host: host, Port: port}); err != nil {
		t.Fatal(err)
	}
	var rep proto.ConnectReply
	if err := proto.Read(guest, proto.TypeConnectReply, &rep); err != nil {
		t.Fatal(err)
	}
	return guest, rep.Code
}

// tlsGuest opens a stream and runs TLS over it, trusting only the VM's CA.
func (h *roHarness) tlsGuest(t *testing.T, host, sni string) (net.Conn, error) {
	t.Helper()
	c, code := h.open(t, host, 443)
	if code != proto.CodeOK {
		t.Fatalf("connect: %s", code)
	}
	ca, err := h.vm.InspectCA()
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	tc := tls.Client(c, &tls.Config{RootCAs: pool, ServerName: sni})
	return tc, tc.Handshake()
}

func send(t *testing.T, c net.Conn, br *bufio.Reader, raw string) *http.Response {
	t.Helper()
	if _, err := io.WriteString(c, raw); err != nil {
		t.Fatal(err)
	}
	method, _, _ := strings.Cut(raw, " ")
	resp, err := http.ReadResponse(br, &http.Request{Method: method})
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp
}

func body(resp *http.Response) string {
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return string(b)
}

func TestReadOnlyTLSGet(t *testing.T) {
	h := newRO(t)
	c, err := h.tlsGuest(t, "example.com", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	resp := send(t, c, br, "GET /a?x=1 HTTP/1.1\r\nHost: example.com\r\nX-Test: 1\r\n\r\n")
	if resp.StatusCode != 200 || resp.Header.Get("X-Seen") != "yes" || body(resp) != "hello /a" {
		t.Fatalf("bad response %v", resp.Status)
	}
	if got := h.lastReq.Load().Header.Get("X-Test"); got != "1" {
		t.Errorf("header not forwarded: %q", got)
	}
	// Keep-alive: HEAD and OPTIONS on the same stream.
	for _, m := range []string{"HEAD", "OPTIONS"} {
		resp := send(t, c, br, m+" /b HTTP/1.1\r\nHost: example.com\r\n\r\n")
		if resp.StatusCode != 200 {
			t.Errorf("%s: %s", m, resp.Status)
		}
		body(resp)
	}
}

func TestReadOnlyRefusals(t *testing.T) {
	cases := map[string]string{
		"post":            "POST /x HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n",
		"put":             "PUT /x HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"get with body":   "GET /x HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello",
		"chunked":         "GET /x HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
		"expect":          "GET /x HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue\r\n\r\n",
		"websocket":       "GET /x HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		"host mismatch":   "GET /x HTTP/1.1\r\nHost: other.example.net\r\n\r\n",
		"host port":       "GET /x HTTP/1.1\r\nHost: example.com:8443\r\n\r\n",
		"absolute target": "GET http://other.example.net/x HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"network path":    "GET //other.example.net/x HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"encoded path":    "GET /%2f%2fother.example.net/x HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"unicode path":    "GET /%EF%BC%8Fother.example.net/x HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"connect":         "CONNECT other.example.net:443 HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"long url":        "GET /" + strings.Repeat("a", maxRequestURI) + " HTTP/1.1\r\nHost: example.com\r\n\r\n",
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			h := newRO(t)
			c, err := h.tlsGuest(t, "example.com", "example.com")
			if err != nil {
				t.Fatal(err)
			}
			resp := send(t, c, bufio.NewReader(c), raw)
			if resp.StatusCode != 403 && resp.StatusCode != 400 {
				t.Errorf("status %s, want 403", resp.Status)
			}
			// The guest is told that the request was refused, not why.
			b := body(resp)
			if b != http.StatusText(resp.StatusCode)+"\n" {
				t.Errorf("guest refusal contract changed: %q", b)
			}
			if b := strings.ToLower(b); strings.Contains(b, "scuro") || strings.Contains(b, "read-only") ||
				strings.Contains(b, "egress") || strings.Contains(b, "policy") {
				t.Errorf("the refusal body names a reason: %q", b)
			}
			if n := h.hits.Load(); n != 0 {
				t.Errorf("upstream was reached %d times", n)
			}
		})
	}
}

func TestReadOnlySNIMismatch(t *testing.T) {
	h := newRO(t)
	if _, err := h.tlsGuest(t, "example.com", "other.example.net"); err == nil {
		t.Fatal("handshake for a different server name succeeded")
	}
}

func TestReadOnlyUpstreamCertVerified(t *testing.T) {
	h := newRO(t)
	h.r.UpstreamTLS = nil // system roots: the test server's cert is not trusted
	if _, err := h.tlsGuest(t, "example.com", "example.com"); err == nil {
		t.Fatal("guest handshake completed although the upstream certificate does not verify")
	}
	if h.hits.Load() != 0 {
		t.Error("upstream was reached")
	}
}

func TestReadOnlyPlainHTTP(t *testing.T) {
	h := newRO(t)
	c, code := h.open(t, "example.com", 80)
	if code != proto.CodeOK {
		t.Fatal(code)
	}
	br := bufio.NewReader(c)
	resp := send(t, c, br, "GET /p HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if resp.StatusCode != 200 || body(resp) != "hello /p" {
		t.Fatalf("bad response %v", resp.Status)
	}
	resp = send(t, c, br, "POST /p HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n")
	if resp.StatusCode != 403 {
		t.Errorf("POST: %s", resp.Status)
	}
}

func TestReadOnlyRateCap(t *testing.T) {
	h := newRO(t) // 60 per minute: burst 10
	c, err := h.tlsGuest(t, "example.com", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	var last int
	for i := 0; i < 12; i++ {
		resp := send(t, c, br, "GET /r HTTP/1.1\r\nHost: example.com\r\n\r\n")
		last = resp.StatusCode
		body(resp)
		if last != 200 {
			if i < 10 {
				t.Fatalf("refused request %d too early: %d", i, last)
			}
			break
		}
	}
	if last != 429 {
		t.Errorf("rate cap did not trigger: %d", last)
	}
}

// fillInspect gives vm n hosts that have used up their rate.
func fillInspect(vm *VM, n int) {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	vm.inspectRate = map[string]*bucket{}
	for i := range n {
		vm.inspectRate[fmt.Sprintf("h%d.test", i)] = &bucket{last: time.Now()}
	}
}

func TestReadOnlyRateCapHoldsWithFullTable(t *testing.T) {
	for _, n := range []int{maxInspectHosts - 1, maxInspectHosts} {
		h := newRO(t)
		fillInspect(h.vm, n-1)
		h.vm.inspectRate["example.com"] = &bucket{last: time.Now()}
		for _, host := range []string{"example.com", "other.test"} {
			if n < maxInspectHosts && host == "other.test" {
				continue // there is room for a new host
			}
			h.r.UpstreamTLS.InsecureSkipVerify = true
			c, err := h.tlsGuest(t, host, host)
			if err != nil {
				t.Fatal(err)
			}
			resp := send(t, c, bufio.NewReader(c), "GET / HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
			body(resp)
			if resp.StatusCode != 429 || h.hits.Load() != 0 {
				t.Errorf("%d hosts, %s: status %d, %d requests reached the server", n, host, resp.StatusCode, h.hits.Load())
			}
		}
	}
}

func TestInspectTableReclaimsOnlyRefilledHosts(t *testing.T) {
	const rpm = 60 // burst 10, refilled in 10 s
	vm := &VM{}
	fillInspect(vm, maxInspectHosts)
	vm.inspectRate["h1.test"].tokens = 5
	if vm.allowInspect("new.test", rpm) {
		t.Fatal("a new host got in while every host was in debt")
	}
	if !vm.allowInspect("h1.test", rpm) || vm.inspectRate["h1.test"].tokens > 4.5 {
		t.Fatal("a known host did not keep its tokens")
	}
	// h2 refills. The next sweep waits its turn, then frees only that host.
	vm.inspectRate["h2.test"].last = time.Now().Add(-time.Minute)
	vm.inspectSwept = time.Now()
	if vm.allowInspect("new.test", rpm) {
		t.Fatal("the table was swept again at once")
	}
	vm.inspectSwept = time.Now().Add(-inspectSweepEvery)
	if !vm.allowInspect("new.test", rpm) {
		t.Fatal("no room after a host refilled")
	}
	if vm.inspectRate["h2.test"] != nil || len(vm.inspectRate) != maxInspectHosts {
		t.Fatalf("%d hosts in the table", len(vm.inspectRate))
	}
	if vm.allowInspect("h3.test", rpm) {
		t.Fatal("an exhausted host was reset")
	}
}

func TestFullRuleStaysOpaque(t *testing.T) {
	h := newRO(t)
	c, code := h.open(t, "full.example.com", 443)
	if code != proto.CodeOK {
		t.Fatal(code)
	}
	// No inspection: the guest talks TLS straight to the real server, so the
	// VM's CA does not sign what it sees.
	tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, ServerName: "full.example.com"})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	if issuer := tc.ConnectionState().PeerCertificates[0].Issuer.CommonName; strings.Contains(issuer, "Scuro") {
		t.Errorf("full rule was inspected (issuer %q)", issuer)
	}
}

func TestNoInspectRefuses(t *testing.T) {
	h := newRO(t)
	h.r.NoInspect = true
	if _, code := h.open(t, "example.com", 443); code != proto.CodeDenied {
		t.Errorf("read_only rule with -no-inspect: %s", code)
	}
	if _, code := h.open(t, "full.example.com", 443); code != proto.CodeOK {
		t.Errorf("full rule with -no-inspect: %s", code)
	}
	c, router := net.Pipe()
	go h.r.Handle(router, h.vm)
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	proto.Write(c, proto.TypeConnectRequest, proto.ConnectRequest{CA: true})
	var rep proto.CAReply
	if err := proto.Read(c, proto.TypeCAReply, &rep); err != nil || rep.Code != proto.CodeDenied || rep.PEM != "" {
		t.Errorf("CA with -no-inspect: %+v %v", rep, err)
	}
}

func TestCAReply(t *testing.T) {
	h := newRO(t)
	c, router := net.Pipe()
	go h.r.Handle(router, h.vm)
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	proto.Write(c, proto.TypeConnectRequest, proto.ConnectRequest{CA: true})
	var rep proto.CAReply
	if err := proto.Read(c, proto.TypeCAReply, &rep); err != nil || rep.Code != proto.CodeOK {
		t.Fatalf("%+v %v", rep, err)
	}
	if strings.Contains(rep.PEM, "PRIVATE") || !strings.Contains(rep.PEM, "BEGIN CERTIFICATE") {
		t.Errorf("unexpected PEM: %q", rep.PEM)
	}
	// IP literals never match the "*" rule.
	if _, code := h.open(t, "93.184.216.34", 443); code != proto.CodeDenied {
		t.Errorf("IP literal against *: %s", code)
	}

}

func TestStreamCutWhenFullRuleBecomesReadOnly(t *testing.T) {
	h := newRO(t)
	c, code := h.open(t, "full.example.com", 443)
	if code != proto.CodeOK {
		t.Fatal(code)
	}
	_ = c
	// Replace the policy: full.example.com is no longer a full rule, only
	// the read_only "*" matches it, so the opaque stream must be cut.
	h.vm.SetPolicy(mustPolicy(t, strings.Replace(roPolicy,
		`,
   {"host":"full.example.com","ports":[443],"access":"full"}`, "", 1)))
	if n := h.r.Revalidate(); n != 1 {
		t.Errorf("Revalidate cut %d streams, want 1", n)
	}
}

// An inspected stream survives the change to read_only, but not with a request
// under way that the new rule refuses.
func TestInspectedUploadCutWhenFullRuleBecomesReadOnly(t *testing.T) {
	const doc = `{"version":1,"name":"ro","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},
 "network":{"egress":[{"host":"full.example.com","ports":[443],"access":"full"}],
  "secrets":[{"name":"llm","env":"LLM_KEY","hosts":["full.example.com"],"header":"Authorization","format":"Bearer {secret}"}],
  "connect_rate":{"per_second":100,"burst":100},"inspect_requests_per_minute":6000}}`
	h := newROWith(t, doc)
	h.r.Secrets = fakeSecrets{vals: map[string]string{"llm": "REAL-LLM-KEY-0001"}, owner: 1005}
	h.r.UpstreamTLS.InsecureSkipVerify = true // the test server's certificate is for example.com
	arrived := make(chan struct{}, 1)
	h.tlsSrv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			arrived <- struct{}{}
		}
		io.Copy(io.Discard, r.Body)
	})
	idle, err := h.tlsGuest(t, "full.example.com", "full.example.com")
	if err != nil {
		t.Fatal(err)
	}
	// An upload that is over leaves the stream as it was.
	if resp := send(t, idle, bufio.NewReader(idle), "POST / HTTP/1.1\r\nHost: full.example.com\r\nContent-Length: 2\r\n\r\nhi"); resp.StatusCode != 200 {
		t.Fatal(resp.Status)
	}
	<-arrived
	upload, err := h.tlsGuest(t, "full.example.com", "full.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(upload, "POST / HTTP/1.1\r\nHost: full.example.com\r\nContent-Length: 100000\r\n\r\n"+strings.Repeat("x", 50000)); err != nil {
		t.Fatal(err)
	}
	<-arrived
	h.vm.SetPolicy(mustPolicy(t, strings.Replace(doc, `"access":"full"`, `"access":"read_only"`, 1)))
	if n := h.r.Revalidate(); n != 1 {
		t.Fatalf("cut %d streams, want the upload alone", n)
	}
	if _, err := io.WriteString(upload, strings.Repeat("x", 50000)); err == nil {
		if _, err = upload.Read(make([]byte, 1)); err == nil {
			t.Error("the upload went on")
		}
	}
	br := bufio.NewReader(idle)
	if resp := send(t, idle, br, "GET / HTTP/1.1\r\nHost: full.example.com\r\n\r\n"); resp.StatusCode != 200 {
		t.Errorf("a read on the other stream: %s", resp.Status)
	}
	if resp := send(t, idle, br, "POST / HTTP/1.1\r\nHost: full.example.com\r\nContent-Length: 0\r\n\r\n"); resp.StatusCode != 403 {
		t.Errorf("an upload on the other stream: %s", resp.Status)
	}
}

func TestRequestHeadMustArriveInTime(t *testing.T) {
	old := requestHeadTimeout
	requestHeadTimeout = 100 * time.Millisecond
	t.Cleanup(func() { requestHeadTimeout = old })
	h := newRO(t)
	c, code := h.open(t, "example.com", 80)
	if code != proto.CodeOK {
		t.Fatal(code)
	}
	br := bufio.NewReader(c)
	for range 2 {
		if resp := send(t, c, br, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"); resp.StatusCode != 200 || body(resp) == "" {
			t.Fatal(resp.Status)
		}
		time.Sleep(150 * time.Millisecond) // idle between requests is no slow head
	}
	head := "GET / HTTP/1.1\r\nX-Slow: " + strings.Repeat("x", 1000)
	for i := range len(head) {
		if _, err := c.Write([]byte{head[i]}); err != nil {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Error("a head that takes seconds was read to its end")
}

func slogDiscard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// recordingConn keeps the raw bytes the guest reads.
type recordingConn struct {
	net.Conn
	got []byte
}

func (r *recordingConn) Read(b []byte) (int, error) {
	n, err := r.Conn.Read(b)
	r.got = append(r.got, b[:n]...)
	return n, err
}

// The router ends an inspected TLS stream with close_notify, so a client
// that reads on after the last response sees the server end the stream, not
// a cut connection (OpenSSL: "unexpected eof").
func TestReadOnlyTLSEndsWithCloseNotify(t *testing.T) {
	h := newRO(t)
	c, code := h.open(t, "example.com", 443)
	if code != proto.CodeOK {
		t.Fatalf("connect: %s", code)
	}
	ca, err := h.vm.InspectCA()
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)
	raw := &recordingConn{Conn: c}
	// TLS 1.2 shows each record's type, alerts included, in the clear.
	tc := tls.Client(raw, &tls.Config{RootCAs: pool, ServerName: "example.com", MaxVersion: tls.VersionTLS12})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(tc)
	resp := send(t, tc, br, "GET /a HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
	if body(resp) != "hello /a" {
		t.Fatal("bad response")
	}
	if _, err := br.ReadByte(); err != io.EOF {
		t.Fatalf("after the last response: %v", err)
	}
	last := byte(0)
	for rest := raw.got; len(rest) >= 5; {
		n := 5 + (int(rest[3])<<8 | int(rest[4]))
		if n > len(rest) {
			break
		}
		last, rest = rest[0], rest[n:]
	}
	if last != 21 { // alert
		t.Errorf("the stream ended with a record of type %d, not an alert (close_notify)", last)
	}
}
