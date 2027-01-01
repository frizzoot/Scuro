package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

func TestForwardCheckJSON(t *testing.T) {
	for _, code := range []string{proto.CodeOK, proto.CodeDenied, proto.CodeServiceUnavailable, proto.CodeUnconfirmed} {
		t.Run(code, func(t *testing.T) {
			vaultCLIBackend(t, func(c net.Conn, req helperipc.Request) {
				if req.Op != helperipc.OpForwardCheck || req.Name != "demo" || req.Port != 8080 {
					t.Errorf("request: %+v", req)
				}
				resp := helperipc.Response{ForwardCode: code}
				if code != proto.CodeOK {
					resp.Error = "forward to demo: " + code
				}
				proto.WriteMax(c, daemon.TypeResponse, resp, helperipc.MaxFrame)
			})
			var out, errOut bytes.Buffer
			status := run([]string{"forward", "check", "demo.scuro", "8080", "-json"}, &out, &errOut)
			var result struct {
				Name string
				Port int
				Code string
			}
			if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.Name != "demo" || result.Port != 8080 || result.Code != code {
				t.Fatalf("result %q, error %v", out.String(), err)
			}
			if (status == 0) != (code == proto.CodeOK) {
				t.Fatalf("status %d, stderr %q", status, errOut.String())
			}
		})
	}
}

func TestParseForward(t *testing.T) {
	for _, c := range []struct {
		args   []string
		listen string
	}{
		{[]string{"vm", "8080"}, "127.0.0.1:8080"},
		{[]string{"vm", "8080", "-listen", "127.0.0.1:9000"}, "127.0.0.1:9000"},
		{[]string{"-listen", "127.0.0.2:9000", "vm", "8080"}, "127.0.0.2:9000"},
		{[]string{"vm", "8080", "-listen", "[::1]:9000"}, "[::1]:9000"},
	} {
		a, err := ParseForward(c.args, io.Discard)
		if err != nil || a.Name != "vm" || a.Port != 8080 || a.Listen != c.listen || a.Raw {
			t.Errorf("%v: %+v %v", c.args, a, err)
		}
	}
	a, err := ParseForward([]string{"vm", "8080", "-raw", "-key-file", "/k"}, io.Discard)
	if err != nil || !a.Raw || a.KeyFile != "/k" {
		t.Errorf("flags: %+v %v", a, err)
	}
	for name, args := range map[string][]string{
		"all addresses": {"vm", "8080", "-listen", "0.0.0.0:9000"},
		"all v6":        {"vm", "8080", "-listen", "[::]:9000"},
		"lan":           {"vm", "8080", "-listen", "10.0.0.5:9000"},
		"hostname":      {"vm", "8080", "-listen", "localhost:9000"},
		"no address":    {"vm", "8080", "-listen", ":9000"},
		"no port":       {"vm"},
		"bad port":      {"vm", "99999"},
		"extra":         {"vm", "8080", "more"},
	} {
		if _, err := ParseForward(args, io.Discard); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestForwardUnit(t *testing.T) {
	u, err := app.ForwardUnit("gpu-llm-server", "8080")
	if err != nil || u != "scuro-forward-gpu-llm-server-8080.service" {
		t.Fatalf("%q %v", u, err)
	}
	for _, c := range [][2]string{{"../x", "1"}, {"a;b", "1"}, {"--help", "1"}, {"vm", "0"}, {"vm", "x"}} {
		if _, err := app.ForwardUnit(c[0], c[1]); err == nil {
			t.Errorf("%v: accepted", c)
		}
	}
}

func TestForwardRunArgv(t *testing.T) {
	a, err := ParseForward([]string{"-d", "vm", "8080", "-listen", "127.0.0.1:9", "-key-file", "/k"}, io.Discard)
	if err != nil || !a.Background {
		t.Fatalf("%+v %v", a, err)
	}
	got := strings.Join(app.ForwardRunArgv("/s", "u.service", a), " ")
	want := "/usr/bin/systemd-run --user --quiet --collect --property=Type=notify --unit=u.service /s forward vm 8080 -listen 127.0.0.1:9 -key-file /k"
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	a.Raw = true
	if !strings.HasSuffix(strings.Join(app.ForwardRunArgv("/s", "u", a), " "), "-raw") {
		t.Error("-raw was lost")
	}
}

func TestForwardReady(t *testing.T) {
	var out strings.Builder
	writeForwardReady(&out, "127.0.0.1:8080", app.ForwardArgs{Name: "vm", Port: 80, KeyFile: "/k/f.key"})
	got := out.String()
	for _, want := range []string{"OK: Forwarding http://127.0.0.1:8080 to vm:80", "Key File  /k/f.key", "Ctrl-C", "another terminal", "$(cat /k/f.key)", "http://127.0.0.1:8080/"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
}

func TestNewForwardKey(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sub", "k.key")
	a, err := newForwardKey(p)
	if err != nil {
		t.Fatal(err)
	}
	b, err := newForwardKey(p)
	if err != nil {
		t.Fatal(err)
	}
	if a == b || len(a) != 64 {
		t.Errorf("keys %q %q", a, b)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	got, _ := os.ReadFile(p)
	if strings.TrimSpace(string(got)) != b {
		t.Error("file does not hold the latest key")
	}
	// A symlink left in place must be replaced, not written through.
	victim := filepath.Join(dir, "victim")
	os.WriteFile(victim, []byte("safe"), 0o644)
	os.Remove(p)
	os.Symlink(victim, p)
	if _, err := newForwardKey(p); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(victim); string(got) != "safe" {
		t.Error("wrote through a symlink")
	}
}

func TestForwardHandler(t *testing.T) {
	var gotAuth, gotHost string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotHost = r.Header.Get("Authorization"), r.Host
		io.WriteString(w, "from the vm")
	}))
	defer backend.Close()
	dial := func() (net.Conn, error) { return net.Dial("tcp", backend.Listener.Addr().String()) }
	h := forwardHandler("sekret", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 18080}, "gpu", 8080, dial, io.Discard)

	do := func(method, host, auth string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://x/health", nil)
		r.Host = host
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		r.Header.Set("Origin", "http://evil.example")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	const good, key = "127.0.0.1:18080", "Bearer sekret"
	for name, c := range map[string]struct {
		method, host, auth string
		want               int
	}{
		"no key":             {"GET", good, "", 401},
		"wrong key":          {"GET", good, "Bearer nope", 401},
		"key without Bearer": {"GET", good, "sekret", 401},
		"cors preflight":     {"OPTIONS", good, "", 401},
		"rebound name":       {"GET", "evil.example:18080", key, 403},
		"rebound, no key":    {"GET", "evil.example:18080", "", 403},
		"wrong port":         {"GET", "127.0.0.1:9", key, 403},
	} {
		gotHost = ""
		if w := do(c.method, c.host, c.auth); w.Code != c.want {
			t.Errorf("%s: got %d, want %d", name, w.Code, c.want)
		}
		if gotHost != "" {
			t.Errorf("%s: reached the VM", name)
		}
	}
	for _, host := range []string{good, "localhost:18080", "[::1]:18080"} {
		w := do("GET", host, key)
		if w.Code != 200 || w.Body.String() != "from the vm" {
			t.Fatalf("%s: %d %q", host, w.Code, w.Body.String())
		}
	}
	if gotAuth != "" {
		t.Errorf("the key reached the VM: %q", gotAuth)
	}
	if gotHost != "127.0.0.1:8080" {
		t.Errorf("guest saw Host %q", gotHost)
	}
	// The forward answers on the address it listens on, and on port 80 also to a
	// client that leaves out the port.
	for _, c := range []struct {
		ip   net.IP
		port int
		host string
		want int
	}{
		{net.IPv4(127, 0, 0, 2), 8080, "127.0.0.2:8080", 200},
		{net.IPv4(127, 0, 0, 1), 8080, "127.0.0.2:8080", 403},
		{net.IPv4(127, 0, 0, 1), 80, "localhost", 200},
		{net.IPv6loopback, 80, "[::1]", 200},
		{net.IPv4(127, 0, 0, 1), 80, "evil.example", 403},
		{net.IPv4(127, 0, 0, 1), 8080, "localhost", 403},
	} {
		h = forwardHandler("sekret", &net.TCPAddr{IP: c.ip, Port: c.port}, "gpu", 8080, dial, io.Discard)
		if w := do("GET", c.host, key); w.Code != c.want {
			t.Errorf("a forward on %s:%d answers Host %q with %d, want %d", c.ip, c.port, c.host, w.Code, c.want)
		}
	}
	// A VM that cannot be reached is a clean error.
	bad := forwardHandler("sekret", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 18080}, "gpu", 8080, func() (net.Conn, error) { return nil, io.ErrClosedPipe }, io.Discard)
	r := httptest.NewRequest("GET", "http://x/", nil)
	r.Host = good
	r.Header.Set("Authorization", key)
	w := httptest.NewRecorder()
	bad.ServeHTTP(w, r)
	if w.Code != 502 {
		t.Errorf("unreachable VM: %d", w.Code)
	}
}

// scuro forward -d reports a forward that listens, so a forward tells systemd
// only then that it is ready. One that cannot listen ends instead.
func TestForwardIsReadyWhenItListens(t *testing.T) {
	scriptedDaemon(t, func(helperipc.Request) helperipc.Response {
		return helperipc.Response{Error: proto.CodeConnectFailed + ": the VM is starting"}
	})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	sock := filepath.Join(t.TempDir(), "notify")
	n, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	t.Setenv("NOTIFY_SOCKET", sock)

	if rc := forwardCmd([]string{"vm", "8080", "-listen", addr, "-raw"}, io.Discard, io.Discard); rc != 1 {
		t.Errorf("a port in use: exit %d, want 1", rc)
	}
	l.Close()
	ended := make(chan int, 1)
	go func() {
		ended <- forwardCmd([]string{"vm", "8080", "-listen", addr, "-raw"}, io.Discard, io.Discard)
	}()
	buf := make([]byte, 64)
	n.SetReadDeadline(time.Now().Add(10 * time.Second))
	if c, err := n.Read(buf); err != nil || string(buf[:c]) != "READY=1" {
		t.Fatalf("got %q %v", buf[:c], err)
	}
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Errorf("ready, but it does not listen: %v", err)
	} else {
		io.Copy(io.Discard, c) // until its dial of the VM ended, which needs the scripted daemon
		c.Close()
	}
	syscall.Kill(os.Getpid(), syscall.SIGTERM)
	if rc := <-ended; rc != 0 {
		t.Errorf("stopped: exit %d", rc)
	}
}
