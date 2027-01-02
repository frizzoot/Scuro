//go:build unix

package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"scuro/internal/agent"
	"scuro/internal/helper"
	"scuro/internal/proto"
	"scuro/internal/vm"
)

// standIn makes this test program a scuro-vz with a guest that is only a goroutine.
// The value says how it behaves.
const standIn = "SCURO_VZ_STAND_IN"

func TestMain(m *testing.M) {
	if how := os.Getenv(standIn); how != "" {
		switch strings.Join(os.Args[1:], " ") {
		case "facts":
			fmt.Printf(`{"sandboxed":%v}`, how == "works")
			return
		case "reach 127.0.0.1 9":
			fmt.Println("Operation not permitted")
			return
		}
		runStandIn(how)
		return
	}
	os.Exit(m.Run())
}

const goodHash = "abc1"

func runStandIn(how string) {
	control := os.NewFile(3, "control")
	c, err := net.FileConn(control)
	if err != nil {
		panic(err)
	}
	control.Close()
	socket := c.(*net.UnixConn)
	var mu sync.Mutex
	onTheirWay := map[int]*os.File{}
	sent := 0
	send := func(m map[string]any, f *os.File) {
		mu.Lock()
		defer mu.Unlock()
		var rights []byte
		if f != nil {
			sent++
			onTheirWay[sent] = f
			m["fd"] = sent
			rights = syscall.UnixRights(int(f.Fd()))
		}
		line, _ := json.Marshal(m)
		socket.WriteMsgUnix(append(line, '\n'), rights, nil)
	}
	in := bufio.NewReader(socket)
	line, err := in.ReadBytes('\n')
	var s setup
	if err != nil || json.Unmarshal(line, &s) != nil {
		os.Exit(1)
	}
	switch how {
	case "refuses":
		send(map[string]any{"event": "stopped", "error": "this Mac cannot run VMs"}, nil)
		os.Exit(1)
	case "crashes":
		os.Exit(3)
	case "garbage":
		socket.Write([]byte("hello\n"))
		time.Sleep(time.Hour)
	case "no descriptor":
		send(map[string]any{"event": "accepted", "port": proto.PortConnect, "fd": 1}, nil)
		time.Sleep(time.Hour)
	}
	send(map[string]any{"event": "started"}, nil)
	if !strings.Contains(s.CommandLine, goodHash) {
		os.WriteFile(s.Console, []byte("Kernel panic"), 0o600)
		send(map[string]any{"event": "stopped"}, nil)
		return
	}
	key, err := agent.ParseTrust(s.CommandLine)
	if err != nil || key == nil {
		panic(fmt.Sprint("no key: ", err))
	}
	ch, err := agent.NewChannel(key)
	if err != nil {
		panic(err)
	}
	if err := ch.Enroll(func() (net.Conn, error) {
		ours, theirs := pair()
		send(map[string]any{"event": "accepted", "port": proto.PortControl}, theirs)
		return ours, nil
	}, 10*time.Second); err != nil {
		panic(err)
	}
	paused := false
	for {
		line, err := in.ReadBytes('\n')
		if err != nil {
			return
		}
		var r request
		if json.Unmarshal(line, &r) != nil {
			os.Exit(1)
		}
		switch r.Op {
		case "received":
			mu.Lock()
			onTheirWay[r.ID].Close()
			delete(onTheirWay, r.ID)
			mu.Unlock()
		case "connect":
			if r.Port != proto.ServicePort {
				send(map[string]any{"id": r.ID, "error": "connection refused"}, nil)
				continue
			}
			ours, theirs := pair()
			send(map[string]any{"id": r.ID}, theirs)
			if !paused { // a paused guest keeps its connections, without an answer
				go func() {
					if answer(ch, ours, filepath.Dir(s.Disks[1].Path)) {
						send(map[string]any{"event": "stopped"}, nil)
						os.Exit(0)
					}
				}()
			}
		case "request_stop":
			send(map[string]any{"id": r.ID, "error": "not possible"}, nil)
		case "pause", "resume", "stop":
			paused = r.Op == "pause"
			send(map[string]any{"id": r.ID}, nil)
			if r.Op == "stop" {
				send(map[string]any{"event": "stopped"}, nil)
				return
			}
		}
	}
}

func pair() (net.Conn, *os.File) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		panic(err)
	}
	f := os.NewFile(uintptr(fds[0]), "")
	defer f.Close()
	c, err := net.FileConn(f)
	if err != nil {
		panic(err)
	}
	return c, os.NewFile(uintptr(fds[1]), "")
}

// answer is the part of the guest agent that the tests need. Files of /scratch are in
// dir. The result is true when the guest must stop.
func answer(ch *agent.Channel, raw net.Conn, dir string) bool {
	c, err := ch.AcceptSecure(raw)
	if err != nil {
		return false
	}
	defer c.Close()
	var h proto.InboundHeader
	if proto.Read(c, proto.TypeInboundHeader, &h) != nil {
		return false
	}
	if h.Shutdown {
		proto.Write(c, proto.TypeShutdownReply, proto.ConnectReply{Code: proto.CodeOK})
		return true
	}
	proto.Write(c, proto.TypeExecReply, proto.ConnectReply{Code: proto.CodeOK})
	argv := h.Exec.Argv
	for i := range argv {
		argv[i] = strings.ReplaceAll(argv[i], "/scratch", dir)
	}
	known := map[string]string{
		"cat /proc/mounts":  "echo '/dev/root / erofs ro,relatime 0 0'; echo '/dev/dm-1 /scratch ext4 rw 0 0'",
		"ls /sys/class/net": "echo lo",
	}
	switch line := strings.Join(argv, " "); {
	case known[line] != "":
		argv = []string{"sh", "-c", known[line]}
	case argv[0] == "/bin/true":
		argv[0] = "true"
	case argv[0] == "date": // a Mac has no nanoseconds here
		argv = []string{"date", "+%s"}
	case argv[0] == "curl" && strings.Contains(line, "-d x https://deb.debian.org"):
		argv = []string{"echo", "403"}
	case argv[0] == "curl" && strings.Contains(line, "deb.debian.org"):
		argv = []string{"echo", "200"}
	case argv[0] == "curl":
		argv = []string{"false"}
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if cmd.Start() != nil {
		return false
	}
	go func() {
		defer in.Close()
		for {
			kind, data, err := proto.ReadExecFrame(c)
			if err != nil || kind == proto.ExecStdinEOF {
				return
			}
			in.Write(data)
		}
	}()
	buf := make([]byte, proto.MaxExecChunk)
	for {
		n, err := out.Read(buf)
		if n > 0 {
			proto.WriteExecFrame(c, proto.ExecStdout, buf[:n])
		}
		if err != nil {
			break
		}
	}
	cmd.Wait()
	proto.WriteExecFrame(c, proto.ExecExit, proto.ExecStatus(int32(cmd.ProcessState.ExitCode())))
	return false
}

func testLab(t *testing.T, how string) *lab {
	t.Helper()
	dir := t.TempDir()
	kernel := filepath.Join(dir, "vmlinuz")
	var packed bytes.Buffer
	w := gzip.NewWriter(&packed)
	w.Write([]byte("kernel"))
	w.Close()
	if err := os.WriteFile(kernel, packed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(standIn, how)
	l, err := newLab(os.Args[0], dir, "workbench", &helper.Image{Root: "/image", Verity: vm.Verity{DataBlocks: 1, RootHash: goodHash, Salt: "00"}}, kernel, "", t.Output())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.close)
	if got, err := os.ReadFile(l.kernel); err != nil || string(got) != "kernel" {
		t.Fatalf("the kernel: %q %v", got, err)
	}
	return l
}

func TestAllTests(t *testing.T) {
	l := testLab(t, "works")
	got := map[string]result{}
	for _, r := range l.runAll() {
		got[r.Test] = r
	}
	if len(got) != 17 {
		t.Errorf("%d tests", len(got))
	}
	for name, r := range got {
		if r.Result == failed {
			t.Errorf("%s: %s", name, r.Detail)
		}
	}
	if r := got["Sandbox of scuro-vz"]; r.Result != passed {
		t.Errorf("%+v", r)
	}
	if r := got["Changed root"]; r.Result != noted || !strings.Contains(r.Detail, "did not start its agent and ended") {
		t.Errorf("%+v", r)
	}
}

func TestFailedStart(t *testing.T) {
	for how, want := range map[string]string{
		"refuses": "this Mac cannot run VMs", "crashes": "exit status 3",
		"garbage": "not valid", "no descriptor": "no descriptor",
	} {
		l := testLab(t, how)
		if g, err := l.boot("one", l.image.Verity); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v %v", how, g, err)
		}
		if len(l.h.machines) != 0 {
			t.Errorf("%s: %d VMs are left", how, len(l.h.machines))
		}
	}
}

// A connection belongs to the VM whose scuro-vz passed it on, and to no other one.
func TestIdentity(t *testing.T) {
	l := testLab(t, "works")
	a, err := l.start("one")
	if err != nil {
		t.Fatal(err)
	}
	b, err := l.start("two")
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range []*guest{a, b} {
		c, err := l.h.Dial(g.cid, proto.ServicePort, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if cid, ok := l.h.PeerCID(c); !ok || cid != g.cid {
			t.Errorf("%d %v, want %d", cid, ok, g.cid)
		}
		c.Close()
	}
	other, _ := net.Pipe()
	if cid, ok := l.h.PeerCID(other); ok {
		t.Errorf("another connection is from %d", cid)
	}
	if _, err := l.h.Dial(a.cid, 1, time.Second); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Errorf("a closed port: %v", err)
	}
	a.kill()
	if _, err := l.h.Dial(a.cid, proto.ServicePort, time.Second); !errors.Is(err, syscall.ENODEV) {
		t.Errorf("a VM that ended: %v", err)
	}
	if _, err := a.ask("pause", 0, time.Second); err == nil {
		t.Error("a VM that ended was paused")
	}
	if out, err := l.exec(b, 5*time.Second, nil, "/bin/true"); err != nil || out.status != 0 {
		t.Errorf("the other VM: %+v %v", out, err)
	}
}

// realProgram is a scuro-vz from make mac-vm. A Mac that runs no VMs can do these tests.
func realProgram(t *testing.T) string {
	t.Helper()
	program := os.Getenv("SCURO_VZ")
	if program == "" {
		t.Skip("SCURO_VZ does not name a scuro-vz")
	}
	return program
}

func TestRealDescriptor(t *testing.T) {
	program := realProgram(t)
	control, theirs := pair()
	defer control.Close()
	cmd := exec.Command(program, "descriptor")
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdin, cmd.Stderr, cmd.ExtraFiles = r, os.Stderr, []*os.File{theirs}
	err = cmd.Start()
	theirs.Close()
	r.Close()
	if err != nil {
		t.Fatal(err)
	}
	m := &machine{control: control.(*net.UnixConn)}
	line, err := bufio.NewReader(readerFunc(m.receive)).ReadString('\n')
	if err != nil || len(m.files) != 1 || !strings.Contains(line, `"fd":1`) {
		t.Fatalf("%q, %d descriptors, %v", line, len(m.files), err)
	}
	if err := errors.Join(m.send(request{ID: 1, Op: "received"}), cmd.Wait()); err != nil {
		t.Error(err)
	}
	// The descriptor works after the end of the program that passed it.
	w.WriteString("hello")
	w.Close()
	defer m.files[0].Close()
	if got, err := io.ReadAll(m.files[0]); err != nil || string(got) != "hello" {
		t.Errorf("%q %v", got, err)
	}
}

func TestRealConfiguration(t *testing.T) {
	program := realProgram(t)
	dir := t.TempDir()
	if work := os.Getenv("SCURO_VZ_FILES"); work != "" { // where its sandbox lets it read
		var err error
		if dir, err = os.MkdirTemp(work, "test-"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
	}
	file := func(name string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, make([]byte, 1<<20), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	good := setup{Kernel: file("kernel"), CommandLine: "panic=-1", Console: filepath.Join(dir, "console"), CPUs: 2, MemoryMiB: 512,
		Disks: []disk{{Path: file("root"), Serial: "scuro-root", ReadOnly: true}, {Path: file("scratch"), Serial: "scuro-scratch"}},
		Ports: []uint32{proto.PortConnect}}
	start := func(s setup) error {
		m, err := newHypervisor().start(program, s, func(uint32) {})
		if m != nil {
			m.kill()
		}
		return err
	}
	facts, err := framework(program)
	t.Logf("%v %v", facts, err)
	if err != nil {
		t.Fatal(err)
	}
	// The kernel is empty. A Mac that can run VMs may start it all the same.
	err = start(good)
	t.Log(err)
	if facts["virtualization"] == false && (err == nil || !strings.Contains(err.Error(), "not available on this hardware")) {
		t.Errorf("a good configuration: %v", err)
	}
	for name, change := range map[string]func(*setup){
		"no disk": func(s *setup) { s.Disks = []disk{{Path: filepath.Join(dir, "missing"), Serial: "scuro-root"}} },
		"serial":  func(s *setup) { s.Disks = []disk{{Path: good.Kernel, Serial: strings.Repeat("x", 30)}} },
	} {
		s := good
		change(&s)
		err := start(s)
		t.Logf("%s: %v", name, err)
		if err == nil || !strings.Contains(err.Error(), "did not start") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
