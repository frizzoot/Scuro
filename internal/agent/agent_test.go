package agent

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"scuro/internal/proto"
)

// fakeUpstream records requests and returns an echo stream for allowed ones.
type fakeUpstream struct {
	mu   sync.Mutex
	seen []string
}

func (f *fakeUpstream) dial(host string, port int) (net.Conn, error) {
	f.mu.Lock()
	f.seen = append(f.seen, Describe(host, port))
	f.mu.Unlock()
	if host == "denied.example" {
		return nil, errors.New("router: denied")
	}
	a, b := net.Pipe()
	go func() { io.Copy(b, b); b.Close() }()
	return a, nil
}

func listen(t *testing.T, serve func(net.Listener, Upstream) error, up Upstream) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go serve(l, up)
	return l.Addr().String()
}

func TestHTTPConnect(t *testing.T) {
	f := &fakeUpstream{}
	addr := listen(t, ServeHTTPConnect, f.dial)

	c, _ := net.Dial("tcp", addr)
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	// Early data after the header must reach the upstream too.
	io.WriteString(c, "CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\nearly")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("resp %v %v", resp, err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(br, buf); err != nil || string(buf) != "early" {
		t.Fatalf("echo %q %v", buf, err)
	}

	for req, want := range map[string]int{
		"CONNECT denied.example:443 HTTP/1.1\r\nHost: denied.example:443\r\n\r\n": 403,
		"GET http://api.example.com/ HTTP/1.1\r\nHost: api.example.com\r\n\r\n":   405,
		"CONNECT api.example.com:0 HTTP/1.1\r\nHost: api.example.com:0\r\n\r\n":   400,
		"CONNECT api.example.com HTTP/1.1\r\nHost: api.example.com\r\n\r\n":       400,
	} {
		c, _ := net.Dial("tcp", addr)
		c.SetDeadline(time.Now().Add(3 * time.Second))
		io.WriteString(c, req)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		c.Close()
		if err != nil || resp.StatusCode != want {
			t.Errorf("%q: got %v %v, want %d", strings.SplitN(req, "\r", 2)[0], resp, err, want)
		}
	}
}

func TestHTTPConnectBoundsTheHead(t *testing.T) {
	addr := listen(t, ServeHTTPConnect, (&fakeUpstream{}).dial)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	go io.WriteString(c, "CONNECT a.example:443 HTTP/1.1\r\nX: "+strings.Repeat("x", 1<<20))
	if n, err := io.Copy(io.Discard, c); n != 0 || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read a head without an end: %d bytes back, %v", n, err)
	}
}

func TestServeSomeLimitsConnections(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	started, finish := make(chan struct{}, 3), make(chan struct{})
	go serveSome(l, 2, func(net.Conn) { started <- struct{}{}; <-finish })
	for range 3 {
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	<-started
	<-started
	select {
	case <-started:
		t.Fatal("served three connections at once")
	case <-time.After(50 * time.Millisecond):
	}
	finish <- struct{}{}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("the third connection was never served")
	}
	close(finish)
}

func TestSOCKS5(t *testing.T) {
	f := &fakeUpstream{}
	addr := listen(t, ServeSOCKS5, f.dial)

	try := func(req []byte) (byte, net.Conn) {
		c, _ := net.Dial("tcp", addr)
		c.SetDeadline(time.Now().Add(3 * time.Second))
		c.Write([]byte{5, 1, 0})
		var greet [2]byte
		if _, err := io.ReadFull(c, greet[:]); err != nil {
			c.Close()
			return 0xff, nil
		}
		c.Write(req)
		var rep [10]byte
		if _, err := io.ReadFull(c, rep[:]); err != nil {
			c.Close()
			return 0xff, nil
		}
		return rep[1], c
	}
	domain := func(name string, port uint16) []byte {
		b := []byte{5, 1, 0, 3, byte(len(name))}
		b = append(b, name...)
		return append(b, byte(port>>8), byte(port))
	}

	code, c := try(domain("api.example.com", 443))
	if code != 0 {
		t.Fatalf("connect code %d", code)
	}
	c.Write([]byte("hi"))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hi" {
		t.Fatalf("echo %q %v", buf, err)
	}
	c.Close()

	if code, c := try(domain("denied.example", 443)); code != 2 {
		t.Errorf("denied: code %d", code)
	} else {
		c.Close()
	}
	if code, c := try([]byte{5, 3, 0, 1, 1, 2, 3, 4, 0, 53}); code != 7 { // UDP ASSOCIATE
		t.Errorf("udp associate: code %d", code)
	} else {
		c.Close()
	}
	if code, c := try([]byte{5, 1, 0, 1, 8, 8, 8, 8, 1, 187}); code != 0 {
		t.Errorf("ipv4: code %d", code)
	} else {
		c.Close()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if strings.Join(f.seen, " ") != "api.example.com:443 denied.example:443 8.8.8.8:443" {
		t.Errorf("upstream saw %v", f.seen)
	}
}

func TestSOCKS5RequiresNoAuth(t *testing.T) {
	addr := listen(t, ServeSOCKS5, (&fakeUpstream{}).dial)
	c, _ := net.Dial("tcp", addr)
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write([]byte{5, 1, 2}) // username/password only
	var rep [2]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil || rep[1] != 0xff {
		t.Fatalf("got %v %v", rep, err)
	}
}

func TestLoadWorkload(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) string {
		p := filepath.Join(dir, "w.json")
		os.WriteFile(p, []byte(s), 0o644)
		return p
	}
	if _, err := LoadWorkload(write(`{"argv":["/usr/bin/python3","-m","app"],"uid":1000,"gid":1000,
		"modules":["/usr/lib/modules/nvidia.ko"],"nvidia_nodes":true}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadWorkload(write(`{"argv":["/bin/sh"],"uid":1000,"gid":1000,
		"modules":["/m/nvidia.ko","/m/nvidia-drm.ko"],"module_params":{"nvidia-drm":"modeset=1 fbdev=1"}}`)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{"argv":["/bin/sh"],"uid":1000,"gid":1000,"modules":["/m/a.ko"],"module_params":{"a":"x;rm -rf /"}}`,
		`{"argv":["/bin/sh"],"uid":1000,"gid":1000,"modules":["/m/a.ko"],"module_params":{"b":"x=1"}}`,
		`{"argv":["/bin/sh"],"uid":0,"gid":0}`,
		`{"argv":["sh"],"uid":1000,"gid":1000}`,
		`{"argv":[],"uid":1000,"gid":1000}`,
		`{"argv":["/bin/sh"],"uid":1000,"gid":1000,"extra":1}`,
		`{"argv":["/bin/sh"],"uid":1000,"gid":1000,"env":["NOEQUALS"]}`,
		`{"argv":["/bin/sh"],"uid":1000,"gid":1000,"modules":["nvidia"]}`,
	} {
		if _, err := LoadWorkload(write(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestParseVolumes(t *testing.T) {
	got, err := ParseVolumes(`console=ttyS0 dm-mod.create="root,,,ro,0 8 verity 1" scuro.volumes=model:/models,set:/data ro` + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != (VolumeMount{"model", "/models"}) || got[1] != (VolumeMount{"set", "/data"}) {
		t.Fatalf("got %v", got)
	}
	if got, err := ParseVolumes("console=ttyS0 ro"); err != nil || len(got) != 0 {
		t.Fatalf("no volumes: %v %v", got, err)
	}
	for _, c := range []string{
		"scuro.volumes=model:/etc",
		"scuro.volumes=model:/models/../etc",
		"scuro.volumes=../x:/models",
		"scuro.volumes=model",
		"scuro.volumes=",
		"scuro.volumes=a:/models,b:/models",
	} {
		if _, err := ParseVolumes(c); err == nil {
			t.Errorf("%q: accepted", c)
		}
	}
}

func TestRouterUpstreamVMDomain(t *testing.T) {
	ask := func(host string) proto.ConnectRequest {
		a, b := net.Pipe()
		defer a.Close()
		got := make(chan proto.ConnectRequest, 1)
		go func() {
			defer b.Close()
			var req proto.ConnectRequest
			proto.Read(b, proto.TypeConnectRequest, &req)
			got <- req
			proto.Write(b, proto.TypeConnectReply, proto.ConnectReply{Code: proto.CodeDenied})
		}()
		RouterUpstream(func() (net.Conn, error) { return a, nil }, nil)(host, 8080)
		return <-got
	}
	if r := ask("gpu-service.scuro"); r.VM != "gpu-service" || r.Host != "" || r.Port != 8080 {
		t.Errorf("workload name: %+v", r)
	}
	for _, host := range []string{"GPU-service.Scuro", "gpu-service.scuro."} {
		if r := ask(host); r.VM != "gpu-service" || r.Host != "" {
			t.Errorf("%s: %+v", host, r)
		}
	}
	if r := ask("Host.scuro."); r.VM != "" {
		t.Errorf("the machine counts as a workload: %+v", r)
	}
	// The machine itself is a router destination, not a workload: no end-to-end
	// session, and the router decides from host_services.
	if r := ask("host.scuro"); r.Host != "host.scuro" || r.VM != "" || r.Port != 8080 {
		t.Errorf("host: %+v", r)
	}
	if r := ask("example.com"); r.Host != "example.com" || r.VM != "" {
		t.Errorf("outside host: %+v", r)
	}
}

func TestVMPorts(t *testing.T) {
	dir := t.TempDir()
	load := func(ports string) error {
		p := filepath.Join(dir, "w.json")
		os.WriteFile(p, []byte(`{"argv":["/bin/x"],"uid":1000,"gid":1000,"vm_ports":`+ports+`}`), 0o644)
		_, err := LoadWorkload(p)
		return err
	}
	if err := load(`[{"local":8080,"vm":"gpu-llm-server","port":8080},{"local":8081,"vm":"host","port":8080}]`); err != nil {
		t.Fatal(err)
	}
	for name, ports := range map[string]string{
		"proxy port": `[{"local":1080,"vm":"a","port":1}]`,
		"bad local":  `[{"local":0,"vm":"a","port":1}]`,
		"bad port":   `[{"local":1,"vm":"a","port":70000}]`,
		"bad name":   `[{"local":1,"vm":"../a","port":1}]`,
		"twice":      `[{"local":1,"vm":"a","port":1},{"local":1,"vm":"b","port":1}]`,
	} {
		if load(ports) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestServeVMPort(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	type dest struct {
		host string
		port int
	}
	got := make(chan dest, 2)
	go ServeVMPort(l, func(host string, port int) (net.Conn, error) {
		got <- dest{host, port}
		a, b := net.Pipe()
		go func() { io.Copy(b, b); b.Close() }()
		return a, nil
	}, VMPort{Local: 1, VM: "gpu", Port: 8080})
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	c.Write([]byte("hi"))
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hi" {
		t.Fatalf("%q %v", buf, err)
	}
	if d := <-got; d.host != "gpu.scuro" || d.port != 8080 {
		t.Errorf("went to %+v", d)
	}
}

func TestScuroSettings(t *testing.T) {
	got := ScuroSettings("# comment scuro.no=1\nroot=/dev/vda scuro.trust=KEY quiet\n  scuro.e2e=on # scuro.tpm=on\n")
	if got != "scuro.trust=KEY scuro.e2e=on" {
		t.Errorf("got %q", got)
	}
}

func TestHostConfigFirstWins(t *testing.T) {
	dir := t.TempDir()
	a, b, c := dir+"/a", dir+"/b", dir+"/c"
	os.WriteFile(b, []byte("no settings here"), 0o644)
	os.WriteFile(c, []byte("scuro.e2e=on"), 0o644)
	s, src := HostConfig(a, b, c)
	if s != "scuro.e2e=on" || src != c {
		t.Errorf("got %q from %q", s, src)
	}
	if s, _ := HostConfig(a, b); s != "" {
		t.Errorf("got %q", s)
	}
}

func TestShutdownHookWithoutWorkload(t *testing.T) {
	done := make(chan struct{})
	old := OnShutdown
	OnShutdown = func() { close(done) }
	defer func() { OnShutdown = old }()
	s := &shutdownState{kill: func(int, syscall.Signal) error { return nil }}
	s.request()
	s.request()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("hook not called")
	}
}

func TestCheckPolicyPorts(t *testing.T) {
	got, err := checkPolicyPorts([]proto.LocalPort{{Local: 8081, VM: "host", Port: 8081}})
	if err != nil || len(got) != 1 || got[0].VM != "host" {
		t.Fatalf("%v %v", got, err)
	}
	for name, in := range map[string][]proto.LocalPort{
		"proxy":     {{Local: 3128, VM: "host", Port: 1}},
		"bad name":  {{Local: 1, VM: "../x", Port: 1}},
		"bad port":  {{Local: 1, VM: "host", Port: 70000}},
		"duplicate": {{Local: 5, VM: "a", Port: 1}, {Local: 5, VM: "b", Port: 1}},
	} {
		if _, err := checkPolicyPorts(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
