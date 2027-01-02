package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/filecopy"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/proto"
)

// fakeVMs is a daemon with one VM at most, a guest agent that works in a
// host directory (vm), and a record of the requests that change something.
type fakeVMs struct {
	mu      sync.Mutex
	vm      string // the "VM's" home directory
	running *helperipc.VMInfo
	saved   map[string]string // name -> image of saved definitions
	vault   bool              // a start makes a vault
	// noCleanStop: the guest cannot answer a clean stop yet.
	noCleanStop bool
	// beforeForce runs when a forced stop arrives, before it is checked.
	beforeForce func(*fakeVMs)
	// onRun runs when the guest runs a command.
	onRun     func()
	imageBoot string // the boot kind of the image "work": "disk" for an imported one
	noImage   bool   // the image list does not have "work"
	leftover  bool   // the lookup of the started VM's disk finds one
	// execChanged: the daemon finds another boot when a command arrives.
	execChanged bool
	checkCode   string // the reply code of a readiness check
	noCheck     bool   // a readiness check gets no reply, as from a VM that hangs
	diskErr     string // the reply of a disk lookup
	listErr     string // the reply of a VM list
	polErr      string // the reply of a policy list
	bootErr     string // the reply of a start of a saved VM
	vaultErr    string // the reply of a vault removal
	plan        helperipc.StartPlan
	savedPorts  map[string][]int // the host ports of each saved VM's policy
	ops         []string
	started     helperipc.Request
	created     helperipc.Request
	planned     helperipc.Request
	removed     helperipc.Request
	vaultGone   string
}

func (f *fakeVMs) op(s string) { f.ops = append(f.ops, s) }

func (f *fakeVMs) did(op string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, o := range f.ops {
		if o == op {
			return true
		}
	}
	return false
}

func newFakeVMs(t *testing.T) *fakeVMs {
	t.Helper()
	f := &fakeVMs{vm: t.TempDir(), saved: map[string]string{}}
	dir, err := os.MkdirTemp("/tmp", "scuro-try-")
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	old := app.DaemonSocket
	app.DaemonSocket = sock
	t.Cleanup(func() { app.DaemonSocket = old; l.Close(); os.RemoveAll(dir) })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeVMs) serve(c net.Conn) {
	defer c.Close()
	var req helperipc.Request
	if proto.ReadMax(c, daemon.TypeRequest, &req, helperipc.MaxFrame) != nil {
		return
	}
	reply := func(r helperipc.Response) { proto.WriteMax(c, daemon.TypeResponse, r, helperipc.MaxFrame) }
	if req.Op == helperipc.OpExec {
		f.exec(c, req)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch req.Op {
	case helperipc.OpPolicies:
		if f.polErr != "" {
			reply(helperipc.Response{Error: f.polErr})
			return
		}
		var pols []helperipc.VMPolicy
		for name := range f.saved {
			text := strings.Replace(workPolicy, `"name":"work"`, `"name":"`+name+`"`, 1)
			pols = append(pols, helperipc.VMPolicy{Name: name, Text: text})
		}
		reply(helperipc.Response{Policies: pols})
	case helperipc.OpImages:
		if f.noImage {
			reply(helperipc.Response{})
			return
		}
		reply(helperipc.Response{Images: []helperipc.ImageInfo{{Name: "work", Boot: f.imageBoot}}})
	case helperipc.OpDisks:
		f.op("disks")
		var disks []helperipc.DiskInfo
		if p, err := policy.Parse([]byte(f.started.Policy)); f.leftover && err == nil {
			disks = append(disks, helperipc.DiskInfo{Name: p.Name, Ephemeral: true})
		}
		reply(helperipc.Response{Disks: disks, Error: f.diskErr})
	case helperipc.OpList:
		if f.listErr != "" {
			reply(helperipc.Response{Error: f.listErr})
			return
		}
		var vms []helperipc.VMInfo
		if f.running != nil {
			vms = append(vms, *f.running)
		}
		for name, image := range f.saved {
			if req.All && (f.running == nil || f.running.Name != name) {
				vms = append(vms, helperipc.VMInfo{Name: name, Image: image, State: helperipc.StateStopped, Definition: "def-" + name})
			}
		}
		reply(helperipc.Response{VMs: vms})
	case helperipc.OpStartPlan:
		f.op("plan")
		f.planned = req
		p, err := policy.Parse([]byte(req.Policy))
		if err != nil || req.Name != "" {
			reply(helperipc.Response{Error: "bad plan request"})
			return
		}
		plan := f.plan
		plan.Name, plan.Image = p.Name, req.Image
		reply(helperipc.Response{StartPlan: &plan})
	case helperipc.OpCreate:
		f.op("create")
		f.created = req
		p, _ := policy.Parse([]byte(req.Policy))
		f.saved[p.Name] = req.Image
		for _, l := range p.Network.Listen {
			if f.savedPorts == nil {
				f.savedPorts = map[string][]int{}
			}
			f.savedPorts[p.Name] = append(f.savedPorts[p.Name], l.Port)
		}
		reply(helperipc.Response{VMs: []helperipc.VMInfo{{Name: p.Name, Definition: "def-" + p.Name}}})
	case helperipc.OpClone:
		f.op("clone")
		f.saved[req.NewName] = f.saved[req.Name]
		reply(helperipc.Response{VMs: []helperipc.VMInfo{{Name: req.NewName, Definition: "def-" + req.NewName}}})
	case helperipc.OpStartSaved:
		f.op(helperipc.OpStartSaved)
		if f.bootErr != "" {
			reply(helperipc.Response{Error: f.bootErr})
			return
		}
		if req.ExpectedDefinition != "def-"+req.Name {
			reply(helperipc.Response{Error: "the saved VM " + req.Name + " was replaced by another definition. Nothing was started"})
			return
		}
		f.running = &helperipc.VMInfo{Name: req.Name, Instance: "i2", State: helperipc.StateRunning, Definition: req.ExpectedDefinition, HostPorts: f.savedPorts[req.Name]}
		reply(helperipc.Response{VMs: []helperipc.VMInfo{*f.running}})
	case helperipc.OpStart:
		f.op("start")
		f.started = req
		p, err := policy.Parse([]byte(req.Policy))
		if err != nil {
			reply(helperipc.Response{Error: err.Error()})
			return
		}
		v := helperipc.VMInfo{Name: p.Name, Instance: "i1", Image: req.Image, State: helperipc.StateRunning}
		for _, l := range p.Network.Listen {
			v.HostPorts = append(v.HostPorts, l.Port)
		}
		if f.vault {
			v.VaultID = "v1"
		}
		f.running = &v
		reply(helperipc.Response{VMs: []helperipc.VMInfo{v}})
	case helperipc.OpStop:
		if req.Force && f.beforeForce != nil {
			f.beforeForce(f)
		}
		switch {
		case f.running == nil || req.Name != f.running.Name:
			reply(helperipc.Response{Error: "not running"})
		case req.ExpectedInstance != f.running.Instance:
			// Also a forced stop by name only: a trial never sends one.
			reply(helperipc.Response{Error: "different instance"})
		case req.Force:
			f.op("force-stop")
			f.running = nil
			reply(helperipc.Response{})
		case f.noCleanStop:
			reply(helperipc.Response{Error: "exact clean shutdown is unavailable"})
		default:
			f.op("stop")
			f.running = nil
			reply(helperipc.Response{})
		}
	case helperipc.OpVaultRemove:
		f.op("vault-rm")
		if f.vaultErr != "" {
			reply(helperipc.Response{Error: f.vaultErr})
			return
		}
		f.vaultGone = req.ExpectedVaultID
		reply(helperipc.Response{})
	case helperipc.OpRemove:
		f.op("remove")
		f.removed = req
		delete(f.saved, req.Name)
		reply(helperipc.Response{})
	case helperipc.OpHostname:
		f.op("hostname")
		reply(helperipc.Response{Hostname: policy.HostnameCandidate(req.Label, 1)})
	default:
		reply(helperipc.Response{Error: "unexpected " + req.Op})
	}
}

// exec is the guest agent: it works in f.vm, and knows three commands.
// upper writes out.txt from in.txt in capitals, fail exits 7, and two
// makes a and b.
func (f *fakeVMs) exec(c net.Conn, req helperipc.Request) {
	reply := func(r helperipc.Response) { proto.WriteMax(c, daemon.TypeResponse, r, helperipc.MaxFrame) }
	f.mu.Lock()
	live := f.running != nil && req.ExpectedInstance == f.running.Instance && !f.execChanged
	checkCode, noCheck := f.checkCode, f.noCheck
	f.mu.Unlock()
	if !live {
		// As the daemon answers: its own code, not a refusal.
		reply(helperipc.Response{Error: "exec in " + req.Name + ": the VM instance is unavailable or changed", ExecCode: proto.CodeInstanceChanged})
		return
	}
	if req.Exec.Kind == proto.ExecCheck {
		if noCheck {
			io.Copy(io.Discard, c) // until the caller gives up
			return
		}
		if checkCode != "" {
			reply(helperipc.Response{Error: "exec in " + req.Name + ": " + checkCode, ExecCode: checkCode})
			return
		}
		reply(helperipc.Response{})
		return
	}
	reply(helperipc.Response{})
	var stdin bytes.Buffer
	for {
		ch, data, err := proto.ReadExecFrame(c)
		if err != nil {
			return
		}
		if ch == proto.ExecStdin {
			stdin.Write(data)
		}
		if ch == proto.ExecStdinEOF {
			break
		}
	}
	at := func(p string) string {
		if filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(f.vm, p) + map[bool]string{true: "/"}[strings.HasSuffix(p, "/")]
	}
	code := int32(0)
	switch req.Exec.Kind {
	case proto.ExecPut:
		if err := filecopy.Unpack(&stdin, at(req.Exec.Path), nil); err != nil {
			code = 1
		}
	case proto.ExecGet:
		paths := []string{at(req.Exec.Path)}
		if req.Exec.Path == "two" {
			paths = []string{at("a"), at("b")}
		}
		var out bytes.Buffer
		if err := filecopy.Pack(&out, paths, req.Exec.Recursive); err != nil {
			code = 1
		} else {
			proto.WriteExecFrame(c, proto.ExecStdout, out.Bytes())
		}
	default:
		f.mu.Lock()
		onRun := f.onRun
		f.mu.Unlock()
		if onRun != nil {
			onRun()
		}
		switch req.Exec.Argv[0] {
		case "upper":
			in, _ := os.ReadFile(at("in.txt"))
			os.WriteFile(at("out.txt"), bytes.ToUpper(in), 0o644)
			proto.WriteExecFrame(c, proto.ExecStdout, []byte("done\n"))
		case "fail":
			code = 7
		case "sleep":
			f.mu.Lock()
			f.op("sleeping")
			f.mu.Unlock()
			io.Copy(io.Discard, c) // until the client closes the session
			return
		case "two":
			os.WriteFile(at("a"), []byte("a"), 0o644)
			os.WriteFile(at("b"), []byte("b"), 0o644)
		}
	}
	proto.WriteExecFrame(c, proto.ExecExit, proto.ExecStatus(code))
}

const workPolicy = `{"version":1,"name":"work","image":{"min_tier":"native"},
 "resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},"network":{"host_exec":true}}`

func trialPolicy(t *testing.T, text string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "work.json")
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func noInterrupts(t *testing.T) chan os.Signal {
	t.Helper()
	oldSSH := sshClientInstalled
	sshClientInstalled = func() bool { return true }
	t.Cleanup(func() { sshClientInstalled = oldSSH })
	c := make(chan os.Signal, 1)
	old := tryInterrupts
	tryInterrupts = func() (<-chan os.Signal, func()) { return c, func() {} }
	t.Cleanup(func() { tryInterrupts = old })
	return c
}

func TestTryCopiesInRunsCopiesOutAndRemoves(t *testing.T) {
	f := newFakeVMs(t)
	f.vault = true
	noInterrupts(t)
	t.Setenv("HOME", t.TempDir())
	pol := trialPolicy(t, workPolicy)
	in := filepath.Join(t.TempDir(), "in.txt")
	os.WriteFile(in, []byte("hello"), 0o644)
	to := t.TempDir()
	var out, errb bytes.Buffer
	rc := tryCmd([]string{"-in", in, "-out", "out.txt", "-to", to, "-image", "work", pol, "--", "upper"}, strings.NewReader(""), &out, &errb)
	if rc != 0 {
		t.Fatalf("rc %d\n%s", rc, errb.String())
	}
	if b, _ := os.ReadFile(filepath.Join(to, "out.txt")); string(b) != "HELLO" {
		t.Fatalf("result %q\n%s", b, errb.String())
	}
	if out.String() != "done\n" {
		t.Errorf("command output %q", out.String())
	}
	s := f.started
	p, _ := policy.Parse([]byte(s.Policy))
	if s.Op != helperipc.OpStart || !s.Forget || s.Image != "work" || !strings.HasPrefix(p.Name, "work-try-") || len(p.Name) != len("work-try-")+6 {
		t.Errorf("start request: op %v forget %v image %q name %q", s.Op, s.Forget, s.Image, p.Name)
	}
	if !f.did("stop") || f.vaultGone != "v1" {
		t.Errorf("not removed: ops %v vault %q", f.ops, f.vaultGone)
	}
	for _, want := range []string{"OK: Ran the command in " + p.Name, "Status", "Copied", filepath.Join(to, "out.txt"), "Removed"} {
		if !strings.Contains(errb.String(), want) {
			t.Errorf("summary lacks %q:\n%s", want, errb.String())
		}
	}
	if entries, _ := os.ReadDir(to); len(entries) != 1 {
		t.Errorf("staging left behind: %v", entries)
	}
}

func TestTryReturnsTheCommandStatus(t *testing.T) {
	f := newFakeVMs(t)
	noInterrupts(t)
	t.Setenv("HOME", t.TempDir())
	var out, errb bytes.Buffer
	if rc := tryCmd([]string{"-image", "work", trialPolicy(t, workPolicy), "--", "fail"}, strings.NewReader(""), &out, &errb); rc != 7 {
		t.Fatalf("rc %d\n%s", rc, errb.String())
	}
	if !f.did("stop") || f.did("vault-rm") {
		t.Errorf("ops %v", f.ops)
	}
}

func TestTryJSON(t *testing.T) {
	newFakeVMs(t)
	noInterrupts(t)
	t.Setenv("HOME", t.TempDir())
	var out, errb bytes.Buffer
	if rc := tryCmd([]string{"-json", "-image", "work", trialPolicy(t, workPolicy), "--", "fail"}, strings.NewReader(""), &out, &errb); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, errb.String())
	}
	var got struct {
		SchemaVersion int          `json:"schema_version"`
		Action        string       `json:"action"`
		Ran           bool         `json:"ran"`
		ExitCode      *int         `json:"exit_code"`
		Removed       bool         `json:"removed"`
		VM            string       `json:"vm"`
		Vault         string       `json:"vault"`
		Outputs       []tryOutput  `json:"outputs"`
		Missing       []tryMissing `json:"missing_outputs"`
		Instance      string       `json:"instance"`
		Error         string       `json:"error"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("%v: %s", err, out.String())
	}
	if got.SchemaVersion != 1 || got.Action != "try" || !got.Ran || got.ExitCode == nil || *got.ExitCode != 7 || !got.Removed || got.VM != "removed" ||
		got.Vault != "none" || got.Outputs == nil || got.Missing == nil || got.Instance != "i1" || got.Error != "" {
		t.Fatalf("%+v", got)
	}
}

// A copy that brings back other names than the one asked for is refused,
// and the VM stays so that nothing in it is lost.
func TestTryRefusesUnexpectedNamesAndKeepsTheVM(t *testing.T) {
	f := newFakeVMs(t)
	noInterrupts(t)
	t.Setenv("HOME", t.TempDir())
	to := t.TempDir()
	var out, errb bytes.Buffer
	rc := tryCmd([]string{"-out", "two", "-to", to, "-image", "work", trialPolicy(t, workPolicy), "--", "two"}, strings.NewReader(""), &out, &errb)
	if rc != 1 || !strings.Contains(errb.String(), `Only "two" was requested`) || !hasRow(errb.String(), "VM", "Running") {
		t.Fatalf("rc %d\n%s", rc, errb.String())
	}
	if f.did("stop") {
		t.Error("the VM was stopped although a copy failed")
	}
	if entries, _ := os.ReadDir(to); len(entries) != 0 {
		t.Errorf("files arrived: %v", entries)
	}
}

func TestTryRefusesBeforeStarting(t *testing.T) {
	f := newFakeVMs(t)
	noInterrupts(t)
	t.Setenv("HOME", t.TempDir())
	to := t.TempDir()
	os.WriteFile(filepath.Join(to, "out.txt"), []byte("mine"), 0o644)
	noAccess := strings.Replace(workPolicy, `"host_exec":true`, `"host_exec":false`, 1)
	for name, args := range map[string][]string{
		"output exists":       {"-out", "out.txt", "-to", to, trialPolicy(t, workPolicy), "--", "upper"},
		"two outputs, a name": {"-out", "a/x", "-out", "b/x", trialPolicy(t, workPolicy), "--", "upper"},
		"missing input":       {"-in", filepath.Join(to, "nothing"), trialPolicy(t, workPolicy), "--", "upper"},
		"no way in":           {trialPolicy(t, noAccess), "--", "upper"},
		"session without ssh": {trialPolicy(t, workPolicy)},
	} {
		var out, errb bytes.Buffer
		if rc := tryCmd(args, strings.NewReader(""), &out, &errb); rc != 1 {
			t.Errorf("%s: rc %d\n%s", name, rc, errb.String())
		}
	}
	if f.did("start") {
		t.Errorf("a refused trial started a VM: %v", f.ops)
	}
	if b, _ := os.ReadFile(filepath.Join(to, "out.txt")); string(b) != "mine" {
		t.Error("an existing file was replaced")
	}
}

// Ctrl-C ends the command and removes the VM.
func TestTryInterruptRemovesTheVM(t *testing.T) {
	f := newFakeVMs(t)
	sig := noInterrupts(t)
	t.Setenv("HOME", t.TempDir())
	go func() {
		for !f.did("sleeping") {
			time.Sleep(5 * time.Millisecond)
		}
		sig <- os.Interrupt
	}()
	var out, errb bytes.Buffer
	rc := tryCmd([]string{"-out", "x", "-to", t.TempDir(), "-image", "work", trialPolicy(t, workPolicy), "--", "sleep"}, strings.NewReader(""), &out, &errb)
	if rc != 130 || !f.did("stop") || !strings.Contains(errb.String(), "interrupt") {
		t.Fatalf("rc %d ops %v\n%s", rc, f.ops, errb.String())
	}
}

// A VM that cannot answer a clean stop yet is turned off, so a trial
// leaves nothing behind.
func TestTryTurnsOffAVMThatIsStillStarting(t *testing.T) {
	f := newFakeVMs(t)
	f.vault, f.noCleanStop = true, true
	noInterrupts(t)
	t.Setenv("HOME", t.TempDir())
	var out, errb bytes.Buffer
	if rc := tryCmd([]string{"-image", "work", trialPolicy(t, workPolicy), "--", "fail"}, strings.NewReader(""), &out, &errb); rc != 7 {
		t.Fatalf("rc %d\n%s", rc, errb.String())
	}
	if !f.did("force-stop") || f.vaultGone != "v1" || !strings.Contains(errb.String(), "Turning off") {
		t.Fatalf("ops %v vault %q\n%s", f.ops, f.vaultGone, errb.String())
	}
}

// Over ssh the copies run in a child `scuro cp`. Its standard output goes
// nowhere, so scp shows no progress meter, and an -out copy arrives through
// the staging directory.
func TestTrySSHCopiesAreQuiet(t *testing.T) {
	newFakeVMs(t)
	noInterrupts(t)
	t.Setenv("HOME", t.TempDir())
	ssh := strings.Replace(workPolicy, `"host_exec":true`, `"listen":[{"port":22,"from":["host"]}]`, 1)
	in := filepath.Join(t.TempDir(), "task.sh")
	os.WriteFile(in, []byte("true"), 0o644)
	to := t.TempDir()
	oldRun, oldWait := selfRun, sshWait
	guest := fakeSSHGuest(0, true, 0)
	selfRun = func(ctx context.Context, args []string, in io.Reader, stdout, e io.Writer) (int, error) {
		if args[0] != "cp" {
			return guest(ctx, args, in, stdout, e)
		}
		if stdout != io.Discard {
			t.Errorf("scp output reaches the terminal: %q", args)
		}
		if dest := args[len(args)-1]; strings.HasSuffix(dest, "/") && filepath.IsAbs(dest) {
			os.WriteFile(filepath.Join(dest, "result.txt"), []byte("ok"), 0o644)
		}
		return 0, nil
	}
	sshWait = func(string, string, int, time.Duration, io.Writer, string) bool { return true }
	t.Cleanup(func() { selfRun, sshWait = oldRun, oldWait })
	var out, errb bytes.Buffer
	if rc := tryCmd([]string{"-in", in, "-out", "result.txt", "-to", to, "-image", "work", trialPolicy(t, ssh), "--", "bash", "task.sh"}, strings.NewReader(""), &out, &errb); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, errb.String())
	}
	if b, _ := os.ReadFile(filepath.Join(to, "result.txt")); string(b) != "ok" {
		t.Fatalf("result %q\n%s", b, errb.String())
	}
}

func TestTryUsage(t *testing.T) {
	for _, args := range [][]string{{}, {"work", "--"}, {"-json", "work"}, {"-t", "-1", "work", "--", "ls"}, {"-wait", "0", "work", "--", "ls"}, {"a", "b", "--", "ls"}} {
		var out, errb bytes.Buffer
		if rc := tryCmd(args, nil, &out, &errb); rc != 2 {
			t.Errorf("%v: rc %d", args, rc)
		}
	}
}

// Over ssh, the command runs as one quoted line in a child `scuro ssh`.
func TestTryOverSSHQuotesTheCommand(t *testing.T) {
	f := newFakeVMs(t)
	noInterrupts(t)
	t.Setenv("HOME", t.TempDir())
	ssh := strings.Replace(workPolicy, `"host_exec":true`, `"listen":[{"port":22,"from":["host"]}]`, 1)
	var calls [][]string
	oldRun, oldWait := selfRun, sshWait
	guest := fakeSSHGuest(3, true, 3)
	selfRun = func(ctx context.Context, args []string, in io.Reader, o, e io.Writer) (int, error) {
		calls = append(calls, args)
		return guest(ctx, args, in, o, e)
	}
	sshWait = func(string, string, int, time.Duration, io.Writer, string) bool { return true }
	t.Cleanup(func() { selfRun, sshWait = oldRun, oldWait })
	var out, errb bytes.Buffer
	rc := tryCmd([]string{"-image", "work", trialPolicy(t, ssh), "--", "sh", "-c", "echo 'a b' 100%"}, strings.NewReader(""), &out, &errb)
	if rc != 3 {
		t.Fatalf("rc %d\n%s", rc, errb.String())
	}
	if len(calls) != 2 || calls[0][0] != "ssh" || calls[0][1] != "-instance" || calls[0][2] != "i1" || !strings.HasPrefix(calls[0][4], `( 'sh' '-c' 'echo '\''a b'\'' 100%' ); s=$?; `) {
		t.Fatalf("calls %q", calls)
	}
	if !f.did("stop") {
		t.Errorf("ops %v", f.ops)
	}
}

func TestCreateSavesFromATemplate(t *testing.T) {
	f := newFakeVMs(t)
	t.Setenv("HOME", t.TempDir())
	pol := trialPolicy(t, workPolicy)
	var out, errb bytes.Buffer
	if rc := createCmd([]string{"box", "-image", "work", "-from", pol}, &out, &errb); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, errb.String())
	}
	p, err := policy.Parse([]byte(f.created.Policy))
	if err != nil || p.Name != "box" || f.created.Image != "work" || !p.Network.HostExec {
		t.Fatalf("create request: %v %+v", err, f.created)
	}
	if f.did("boot") || f.did("start") {
		t.Errorf("create started the VM: %v", f.ops)
	}
	for _, want := range []string{"OK: Created box", pol, "Stopped"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	// -image chooses the image.
	out.Reset()
	if rc := createCmd([]string{"-json", "-start", "-image", "custom", "-from", pol, "box2"}, &out, &errb); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, errb.String())
	}
	var got struct {
		Action, Name, Image string
		VM                  helperipc.VMInfo
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.Action != "create" || got.Name != "box2" || got.Image != "custom" || got.VM.Instance != "i2" {
		t.Fatalf("%v %+v\n%s", err, got, out.String())
	}
}

func TestCreateDryRunAndShortCapacity(t *testing.T) {
	f := newFakeVMs(t)
	t.Setenv("HOME", t.TempDir())
	pol := trialPolicy(t, workPolicy)
	var out, errb bytes.Buffer
	if rc := createCmd([]string{"-dry-run", "-image", "work", "-from", pol, "box"}, &out, &errb); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, errb.String())
	}
	if !strings.HasPrefix(out.String(), "box\n") || !strings.Contains(out.String(), "Start plan for box") || !strings.Contains(out.String(), pol) {
		t.Errorf("dry run:\n%s", out.String())
	}
	f.plan.Capacity.Problems = []string{"not enough memory"}
	if rc := createCmd([]string{"-start", "-image", "work", "-from", pol, "box"}, &out, &errb); rc != 1 {
		t.Errorf("start with short capacity: rc %d", rc)
	}
	if f.did("create") {
		t.Errorf("saved although nothing may be: %v", f.ops)
	}
	// A preview of the start fails as the start would; a preview of the
	// save only warns, as the save does.
	errb.Reset()
	if rc := createCmd([]string{"-dry-run", "-start", "-image", "work", "-from", pol, "box"}, &out, &errb); rc != 1 || !strings.Contains(errb.String(), "Error: Not enough memory") {
		t.Errorf("preview of a start with short capacity: rc %d\n%s", rc, errb.String())
	}
	errb.Reset()
	if rc := createCmd([]string{"-dry-run", "-image", "work", "-from", pol, "box"}, &out, &errb); rc != 0 || !strings.Contains(errb.String(), "Warning: Not enough memory") {
		t.Errorf("preview of a save with short capacity: rc %d\n%s", rc, errb.String())
	}
	if f.did("create") || f.did("start") || f.did("boot") {
		t.Errorf("a preview did something: %v", f.ops)
	}
	// Without -start the definition is saved, with a warning.
	errb.Reset()
	if rc := createCmd([]string{"-image", "work", "-from", pol, "box"}, &out, &errb); rc != 0 || !strings.Contains(errb.String(), "Warning: Not enough memory") {
		t.Errorf("rc %d\n%s", rc, errb.String())
	}
	var o, e bytes.Buffer
	if rc := createCmd([]string{"-image", "work", "-from", pol, "-hostname", "Bad_Name", "box"}, &o, &e); rc != 1 || !strings.Contains(e.String(), "not a valid hostname") {
		t.Errorf("bad hostname: rc %d\n%s", rc, e.String())
	}
	e.Reset()
	if rc := createCmd([]string{"-image", "work", "-from", pol, " padded"}, &o, &e); rc != 1 || !strings.Contains(e.String(), "cannot start or end with a space") {
		t.Errorf("bad label: rc %d\n%s", rc, e.String())
	}
	// A label gets a hostname made from it, shown with the result.
	f.plan.Capacity.Problems = nil
	o.Reset()
	if rc := createCmd([]string{"-image", "work", "-from", pol, "-dry-run", "-json", "Build Box"}, &o, &e); rc != 0 ||
		!strings.Contains(o.String(), `"name": "build-box"`) || !strings.Contains(o.String(), `"label": "Build Box"`) {
		t.Errorf("label: rc %d\n%s%s", rc, o.String(), e.String())
	}
	for _, args := range [][]string{
		{"-image", "work", "-from", pol},
		{"-from", "", "box"},
		{"-forget-on-stop", "-image", "work", "-from", pol, "box"},
		{"-start", "-reuse-vault", "-image", "work", "-from", pol, "box"},
		{"-reuse-vault", "-hostname", "box", "-image", "work", "-from", pol, "box"},
		{"-start", "-reuse-vault", "-reuse-disk", "-hostname", "box", "-image", "work", "-from", pol, "box"},
		{"-start", "-reuse-disk", "-forget-on-stop", "-hostname", "box", "-image", "work", "-from", pol, "box"},
	} {
		if rc := createCmd(args, &o, &e); rc != 2 {
			t.Errorf("%v: rc %d", args, rc)
		}
	}
	// Without -from, the new VM copies the debian policy.
	dir := t.TempDir()
	writeProjectFile(t, filepath.Join(dir, "debian.json"), readProjectFile(t, pol))
	t.Setenv("SCURO_POLICY_PATH", dir)
	f.plan.Capacity.Problems = nil
	o.Reset()
	if rc := createCmd([]string{"-dry-run", "box"}, &o, &e); rc != 0 || !strings.Contains(o.String(), filepath.Join(dir, "debian.json")) {
		t.Errorf("default template: rc %d\n%s%s", rc, &o, &e)
	}
}

// A policy name boots the image with that name, even when a saved VM with
// that name uses another image. A policy file needs -image.
func TestCreateTemplateImage(t *testing.T) {
	f := newFakeVMs(t)
	t.Setenv("HOME", t.TempDir())
	pol := trialPolicy(t, workPolicy)
	dir := t.TempDir()
	writeProjectFile(t, filepath.Join(dir, "work.json"), readProjectFile(t, pol))
	t.Setenv("SCURO_POLICY_PATH", dir)
	f.saved["work"] = "custom"
	var out, errb bytes.Buffer
	if rc := createCmd([]string{"-from", "work", "box"}, &out, &errb); rc != 0 || f.created.Image != "work" {
		t.Fatalf("rc %d image %q\n%s", rc, f.created.Image, errb.String())
	}
	errb.Reset()
	if rc := createCmd([]string{"-from", pol, "box3"}, &out, &errb); rc != 1 || !strings.Contains(errb.String(), "Add -image IMAGE") {
		t.Errorf("policy file without -image: rc %d\n%s", rc, errb.String())
	}
	errb.Reset()
	if rc := tryCmd([]string{pol, "--", "true"}, strings.NewReader(""), &out, &errb); rc != 1 || !strings.Contains(errb.String(), "Add -image IMAGE") {
		t.Errorf("try with a policy file without -image: rc %d\n%s", rc, errb.String())
	}
}

// hasRow reports whether out has a summary row label with value.
func hasRow(out, label, value string) bool {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && strings.Join(f[:len(f)-1], " ") == label && f[len(f)-1] == value {
			return true
		}
	}
	return false
}

// A forced stop names the trial's instance. A VM that took the name between
// the clean stop and the forced one keeps running.
func TestTryForcedStopSparesAReplacement(t *testing.T) {
	f := newFakeVMs(t)
	f.noCleanStop = true
	f.beforeForce = func(f *fakeVMs) {
		f.running = &helperipc.VMInfo{Name: f.running.Name, Instance: "i9", State: helperipc.StateRunning}
	}
	noInterrupts(t)
	t.Setenv("HOME", t.TempDir())
	var out, errb bytes.Buffer
	rc := tryCmd([]string{"-image", "work", trialPolicy(t, workPolicy), "--", "fail"}, strings.NewReader(""), &out, &errb)
	if rc != 7 {
		t.Fatalf("rc %d\n%s", rc, errb.String())
	}
	if f.did("force-stop") || f.running == nil || f.running.Instance != "i9" {
		t.Fatalf("the replacement was touched: ops %v\n%s", f.ops, errb.String())
	}
	if !hasRow(errb.String(), "VM", "Removed") {
		t.Errorf("summary:\n%s", errb.String())
	}
}

// When the VM list cannot be read, nothing is stopped by guess, and the
// summary and the exit status say that the cleanup is not confirmed.
func TestTryReportsUnconfirmedCleanup(t *testing.T) {
	f := newFakeVMs(t)
	f.vault = true
	// The list fails once the command runs, so the wait for the VM works.
	f.onRun = func() { f.mu.Lock(); f.listErr = "the daemon is busy"; f.mu.Unlock() }
	noInterrupts(t)
	t.Setenv("HOME", t.TempDir())
	var out, errb bytes.Buffer
	if rc := tryCmd([]string{"-image", "work", trialPolicy(t, workPolicy), "--", "two"}, strings.NewReader(""), &out, &errb); rc != 1 {
		t.Fatalf("rc %d\n%s", rc, errb.String())
	}
	s := errb.String()
	if f.did("stop") || f.did("vault-rm") || !hasRow(s, "VM", "Unknown") || !hasRow(s, "Vault", "Unknown") ||
		!strings.Contains(s, "Error: Cannot read the VM list") || !strings.Contains(s, "scuro ps -a") || strings.Contains(s, "Removed") {
		t.Fatalf("ops %v\n%s", f.ops, s)
	}
	out.Reset()
	errb.Reset()
	f.mu.Lock()
	f.listErr = ""
	f.mu.Unlock()
	if rc := tryCmd([]string{"-json", "-image", "work", trialPolicy(t, workPolicy), "--", "two"}, strings.NewReader(""), &out, &errb); rc != 1 {
		t.Fatalf("json rc %d\n%s", rc, errb.String())
	}
	var got struct {
		Removed bool   `json:"removed"`
		VM      string `json:"vm"`
		Vault   string `json:"vault"`
		Error   string `json:"error"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.Removed || got.VM != "unknown" || got.Vault != "unknown" || got.Error == "" {
		t.Fatalf("%v %+v", err, got)
	}
}

// A vault that cannot be removed is reported as kept, the VM as removed.
func TestTryReportsAKeptVault(t *testing.T) {
	f := newFakeVMs(t)
	f.vault, f.vaultErr = true, "the vault is in use"
	noInterrupts(t)
	t.Setenv("HOME", t.TempDir())
	var out, errb bytes.Buffer
	if rc := tryCmd([]string{"-image", "work", trialPolicy(t, workPolicy), "--", "two"}, strings.NewReader(""), &out, &errb); rc != 1 {
		t.Fatalf("rc %d\n%s", rc, errb.String())
	}
	s := errb.String()
	if !f.did("stop") || !hasRow(s, "VM", "Removed") || !hasRow(s, "Vault", "Kept") || !strings.Contains(s, "scuro vault rm -id v1 work-try-") {
		t.Fatalf("ops %v\n%s", f.ops, s)
	}
}

// A failed command keeps its status, also when an -out path is missing. The
// paths that did arrive are copied, and the VM stays for a copy by hand.
func TestTryFailedCommandWithMissingOutput(t *testing.T) {
	f := newFakeVMs(t)
	noInterrupts(t)
	t.Setenv("HOME", t.TempDir())
	os.WriteFile(filepath.Join(f.vm, "log.txt"), []byte("why"), 0o644)
	to := t.TempDir()
	var out, errb bytes.Buffer
	rc := tryCmd([]string{"-out", "log.txt", "-out", "result.txt", "-to", to, "-image", "work", trialPolicy(t, workPolicy), "--", "fail"}, strings.NewReader(""), &out, &errb)
	if rc != 7 {
		t.Fatalf("rc %d\n%s", rc, errb.String())
	}
	s := errb.String()
	if !hasRow(s, "Status", "7") || !hasRow(s, "Copied", filepath.Join(to, "log.txt")) || !hasRow(s, "Not Copied", "result.txt") ||
		!hasRow(s, "VM", "Running") || !strings.Contains(s, "scuro cp work-try-") || f.did("stop") {
		t.Fatalf("ops %v\n%s", f.ops, s)
	}
	if b, _ := os.ReadFile(filepath.Join(to, "log.txt")); string(b) != "why" {
		t.Errorf("log %q", b)
	}
}

// A file that appears in the -to directory while the command runs, such as the
// result of another trial, is never replaced. The copy stays in its staging
// directory.
func TestTryNeverReplacesAFileThatAppeared(t *testing.T) {
	f := newFakeVMs(t)
	noInterrupts(t)
	t.Setenv("HOME", t.TempDir())
	os.WriteFile(filepath.Join(f.vm, "in.txt"), []byte("mine"), 0o644)
	to := t.TempDir()
	dst := filepath.Join(to, "out.txt")
	f.onRun = func() { os.WriteFile(dst, []byte("other trial"), 0o644) }
	var out, errb bytes.Buffer
	rc := tryCmd([]string{"-out", "out.txt", "-to", to, "-image", "work", trialPolicy(t, workPolicy), "--", "upper"}, strings.NewReader(""), &out, &errb)
	if rc != 1 {
		t.Fatalf("rc %d\n%s", rc, errb.String())
	}
	if b, _ := os.ReadFile(dst); string(b) != "other trial" {
		t.Fatalf("the other file was replaced: %q", b)
	}
	stages, _ := filepath.Glob(filepath.Join(to, ".scuro-try-*", "out.txt"))
	if len(stages) != 1 {
		t.Fatalf("staged copies %v\n%s", stages, errb.String())
	}
	if b, _ := os.ReadFile(stages[0]); string(b) != "MINE" {
		t.Errorf("staged copy %q", b)
	}
	if !strings.Contains(errb.String(), "The file exists") || !hasRow(errb.String(), "VM", "Running") {
		t.Errorf("summary:\n%s", errb.String())
	}
}

// Two trials that publish the same name at once: one wins, the other is
// refused, and neither replaces the other's file.
func TestPublishNoReplaceHasOneWinner(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "result.txt")
	srcs := []string{filepath.Join(dir, "a"), filepath.Join(dir, "b")}
	for _, s := range srcs {
		os.WriteFile(s, []byte(filepath.Base(s)), 0o644)
	}
	errs := make([]error, 2)
	var wg sync.WaitGroup
	for i, s := range srcs {
		wg.Add(1)
		go func() { defer wg.Done(); errs[i] = publishNoReplace(s, dst) }()
	}
	wg.Wait()
	if (errs[0] == nil) == (errs[1] == nil) {
		t.Fatalf("errors %v", errs)
	}
	loser := 0
	if errs[0] == nil {
		loser = 1
	}
	if !os.IsExist(errs[loser]) {
		t.Errorf("refusal %v", errs[loser])
	}
	b, _ := os.ReadFile(dst)
	if string(b) != filepath.Base(srcs[1-loser]) {
		t.Errorf("result %q", b)
	}
	if _, err := os.Stat(srcs[loser]); err != nil {
		t.Errorf("the refused copy is gone: %v", err)
	}
	// A directory is published the same way.
	sub := filepath.Join(dir, "d")
	os.Mkdir(sub, 0o755)
	if err := publishNoReplace(sub, filepath.Join(dir, "out")); err != nil {
		t.Fatal(err)
	}
	os.Mkdir(sub, 0o755)
	if err := publishNoReplace(sub, filepath.Join(dir, "out")); !os.IsExist(err) {
		t.Fatalf("a second directory: %v", err)
	}
}

// A VM created with -project joins it once it is saved. A project that
// cannot take it stops the command before anything is saved.
func TestCreateInProject(t *testing.T) {
	f := newFakeVMs(t)
	t.Setenv("HOME", t.TempDir())
	pol := trialPolicy(t, workPolicy)
	projectRun(t, 0, "create", "lab")
	var out, errb bytes.Buffer
	if rc := createCmd([]string{"-project", "missing", "-image", "work", "-from", pol, "box"}, &out, &errb); rc != 1 || f.did("create") {
		t.Fatalf("rc %d\n%s", rc, &errb)
	}
	if rc := createCmd([]string{"-project", "lab", "-image", "work", "-from", pol, "box"}, &out, &errb); rc != 0 ||
		!strings.Contains(out.String(), "OK: Added box to lab") || !hasRow(out.String(), "Check", "Pass") {
		t.Fatalf("rc %d\n%s%s", rc, &out, &errb)
	}
	if rc := createCmd([]string{"-project", "lab", "-image", "work", "-from", pol, "box"}, &out, &errb); rc != 1 {
		t.Fatalf("a member twice: rc %d", rc)
	}
	out.Reset()
	if rc := createCmd([]string{"-project", "lab", "-json", "-image", "work", "-from", pol, "box2"}, &out, &errb); rc != 0 ||
		!strings.Contains(out.String(), `"project": "lab"`) || !strings.Contains(out.String(), `"project_check": "Pass"`) {
		t.Fatalf("rc %d\n%s%s", rc, &out, &errb)
	}
	if r := checkJSON(t, 0, "lab"); len(r.Members) != 2 {
		t.Fatalf("%+v", r)
	}
	var o, e bytes.Buffer
	if rc := run([]string{"create", "-start", "-forget-on-stop", "-project", "lab", "-image", "work", "-from", pol, "box3"}, &o, &e); rc != 2 || !strings.Contains(e.String(), "cannot join a project") {
		t.Fatalf("rc %d %s", rc, &e)
	}
}

// A create that saved the VM and then could not join the project or start
// it fails, says what stays, and for -json writes a partial result that
// names only the steps done.
func TestCreatePartialResult(t *testing.T) {
	f := newFakeVMs(t)
	t.Setenv("HOME", t.TempDir())
	pol := trialPolicy(t, workPolicy)
	projectRun(t, 0, "create", "lab")
	type partial struct {
		SchemaVersion    int `json:"schema_version"`
		Action, Name     string
		Label, Outcome   string
		Completed        []string
		FailedStep       string `json:"failed_step"`
		Project          string
		ProjectRequested string `json:"project_requested"`
		VM               *helperipc.VMInfo
	}
	read := func(out *bytes.Buffer) partial {
		t.Helper()
		var got partial
		if err := json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return got
	}
	// The join fails after the save: no start is tried.
	f.polErr = "cannot read the saved VMs"
	var out, errb bytes.Buffer
	rc := createCmd([]string{"-json", "-start", "-project", "lab", "-image", "work", "-from", pol, "api"}, &out, &errb)
	got := read(&out)
	if rc != 1 || got.SchemaVersion != 1 || got.Action != "create" || got.Name != "api" || got.Outcome != "partial" ||
		!slices.Equal(got.Completed, []string{"save"}) || got.FailedStep != "join" || got.ProjectRequested != "lab" || got.Project != "" || got.VM != nil {
		t.Fatalf("join: rc %d %+v\n%s", rc, got, &errb)
	}
	if !f.did("create") || f.did("boot") || !strings.Contains(errb.String(), "project add lab api") {
		t.Fatalf("join: ops %v\n%s", f.ops, &errb)
	}
	// The start is refused after the save and the join.
	f.polErr, f.bootErr = "", "not enough memory"
	out.Reset()
	errb.Reset()
	rc = createCmd([]string{"-json", "-start", "-project", "lab", "-image", "work", "-from", pol, "web"}, &out, &errb)
	got = read(&out)
	if rc != 1 || got.Outcome != "partial" || !slices.Equal(got.Completed, []string{"save", "join"}) || got.FailedStep != "start" ||
		got.Project != "lab" || got.ProjectRequested != "lab" || got.VM != nil {
		t.Fatalf("start: rc %d %+v\n%s", rc, got, &errb)
	}
	if !strings.Contains(errb.String(), "Not enough memory") || !strings.Contains(errb.String(), "stays saved and stopped") || !strings.Contains(errb.String(), "scuro start @web") {
		t.Fatalf("start: words\n%s", &errb)
	}
	// Without -json only the words say it, and the exit status is 1.
	out.Reset()
	errb.Reset()
	if rc := createCmd([]string{"-start", "-image", "work", "-from", pol, "db"}, &out, &errb); rc != 1 ||
		!strings.Contains(out.String(), "OK: Created db") || strings.Contains(out.String(), "{") || !strings.Contains(errb.String(), "stays saved and stopped") {
		t.Fatalf("text: rc %d\n%s%s", rc, &out, &errb)
	}
	// A clone that cannot start says the same.
	out.Reset()
	errb.Reset()
	rc = cloneCmd([]string{"-json", "-start", "db", "db2"}, &out, &errb)
	if got = read(&out); rc != 1 || got.Action != "clone" || !slices.Equal(got.Completed, []string{"save"}) || got.FailedStep != "start" {
		t.Fatalf("clone: rc %d %+v\n%s", rc, got, &errb)
	}
}

// The advanced start options save and start in one start, with the label,
// and the preview asks for the plan of exactly that start.
func TestCreateAdvancedStartIsOneStart(t *testing.T) {
	f := newFakeVMs(t)
	t.Setenv("HOME", t.TempDir())
	pol := trialPolicy(t, workPolicy)
	var out, errb bytes.Buffer
	if rc := createCmd([]string{"-start", "-reuse-vault", "-hostname", "work", "-image", "work", "-from", pol, "Old Work"}, &out, &errb); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, errb.String())
	}
	if !f.planned.ReuseVault || f.planned.Op != helperipc.OpStartPlan {
		t.Errorf("plan request: %+v", f.planned)
	}
	if s := f.started; s.Op != helperipc.OpStart || !s.ReuseVault || s.ReuseDisk || s.Forget || s.Label != "Old Work" || f.did("create") || f.did(helperipc.OpStartSaved) {
		t.Errorf("start: %+v ops %v", s, f.ops)
	}
	for _, want := range []string{"Created \"Old Work\"", "Kept vault attached", "Started work"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	f.running = nil
	out.Reset()
	if rc := createCmd([]string{"-start", "-forget-on-stop", "-json", "-image", "work", "-from", pol, "Scratch Work"}, &out, &errb); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, errb.String())
	}
	if s := f.started; !s.Forget || s.ReuseVault || !strings.Contains(out.String(), `"forget_on_stop": true`) {
		t.Errorf("forget: %+v\n%s", s, out.String())
	}
}

// withoutInstance drops the -instance ID that binds a child `scuro ssh` to
// the trial's boot.
func withoutInstance(args []string) []string {
	if len(args) > 3 && args[0] == "ssh" && args[1] == "-instance" {
		return append([]string{"ssh"}, args[3:]...)
	}
	return args
}

// fakeSSHGuest is a child `scuro ssh` to a guest whose command exits with
// status. record: the guest writes its exit record (the connection held
// until the command ended). sshRC is the status of the ssh child itself.
func fakeSSHGuest(status int, record bool, sshRC int) func(context.Context, []string, io.Reader, io.Writer, io.Writer) (int, error) {
	written := false
	return func(_ context.Context, args []string, _ io.Reader, stdout, _ io.Writer) (int, error) {
		args = withoutInstance(args)
		if args[0] != "ssh" || len(args) < 3 {
			return 0, nil
		}
		switch line := args[2]; {
		case strings.HasPrefix(line, "( ") && strings.Contains(line, ".scuro-try-exit-"):
			written = record
			return sshRC, nil
		case strings.HasPrefix(line, "cat ") && strings.Contains(line, ".scuro-try-exit-"):
			if !written {
				return 1, nil
			}
			fmt.Fprintf(stdout, "%d\n", status)
			return 0, nil
		}
		return 0, nil
	}
}

// A3: the status of the ssh child never stands for the guest's exit status
// by itself. A guest exit 255 with its record is a result; a lost connection
// without one is unknown, with a null exit code and a failed Scuro status.
func TestTryOverSSHConfirmsHowTheCommandEnded(t *testing.T) {
	ssh := strings.Replace(workPolicy, `"host_exec":true`, `"listen":[{"port":22,"from":["host"]}]`, 1)
	for _, c := range []struct {
		name             string
		status, sshRC    int
		record           bool
		rc               int
		ran, unconfirmed bool
		exitCode         any
	}{
		{"guest exit 7", 7, 7, true, 0, true, false, float64(7)},
		{"guest exit 255", 255, 255, true, 0, true, false, float64(255)},
		{"connection lost after the command ended", 0, 255, true, 0, true, false, float64(0)},
		{"connection lost mid-command", 0, 255, false, 1, false, true, nil},
		{"authentication failed", 0, 255, false, 1, false, true, nil},
		{"ssh child failed at once", 0, 1, false, 1, false, true, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeVMs(t)
			noInterrupts(t)
			t.Setenv("HOME", t.TempDir())
			oldRun, oldWait := selfRun, sshWait
			selfRun = fakeSSHGuest(c.status, c.record, c.sshRC)
			sshWait = func(string, string, int, time.Duration, io.Writer, string) bool { return true }
			t.Cleanup(func() { selfRun, sshWait = oldRun, oldWait })
			var out, errb bytes.Buffer
			rc := tryCmd([]string{"-json", "-image", "work", trialPolicy(t, ssh), "--", "task"}, strings.NewReader(""), &out, &errb)
			var got map[string]any
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatalf("rc %d: %v\n%s\n%s", rc, err, out.String(), errb.String())
			}
			if rc != c.rc || got["ran"] != c.ran || got["unconfirmed"] != c.unconfirmed || got["exit_code"] != c.exitCode {
				t.Fatalf("rc %d, want %d; %v", rc, c.rc, got)
			}
			if c.unconfirmed && !strings.Contains(fmt.Sprint(got["error"]), "may have run") {
				t.Errorf("error %v", got["error"])
			}
			if !f.did("stop") {
				t.Errorf("the VM was not removed: %v", f.ops)
			}
		})
	}
	// Text output: an unknown end is an error, never a status.
	newFakeVMs(t)
	noInterrupts(t)
	t.Setenv("HOME", t.TempDir())
	oldRun, oldWait := selfRun, sshWait
	selfRun = fakeSSHGuest(0, false, 255)
	sshWait = func(string, string, int, time.Duration, io.Writer, string) bool { return true }
	t.Cleanup(func() { selfRun, sshWait = oldRun, oldWait })
	var out, errb bytes.Buffer
	if rc := tryCmd([]string{"-image", "work", trialPolicy(t, ssh), "--", "task"}, strings.NewReader(""), &out, &errb); rc != 1 ||
		!strings.Contains(errb.String(), "Cannot confirm that the command ran") || strings.Contains(errb.String(), "Status   255") {
		t.Fatalf("rc %d\n%s", rc, errb.String())
	}
}

// A3: without an ssh client the trial is refused before any VM starts.
func TestTryWithoutSSHClientStartsNothing(t *testing.T) {
	f := newFakeVMs(t)
	noInterrupts(t)
	sshClientInstalled = func() bool { return false }
	t.Setenv("HOME", t.TempDir())
	ssh := strings.Replace(workPolicy, `"host_exec":true`, `"listen":[{"port":22,"from":["host"]}]`, 1)
	var out, errb bytes.Buffer
	if rc := tryCmd([]string{"-image", "work", trialPolicy(t, ssh), "--", "task"}, strings.NewReader(""), &out, &errb); rc != 1 || f.did("start") || !strings.Contains(errb.String(), "ssh is not installed") {
		t.Fatalf("rc %d ops %v\n%s", rc, f.ops, errb.String())
	}
}

// A2: a trial of an imported disk image asks for a fresh copy of the disk,
// which goes with the VM, and the result accounts for it. A Scuro image's
// policy is left as it is.
func TestTryImportedDiskIsEphemeral(t *testing.T) {
	for _, imported := range []bool{true, false} {
		f := newFakeVMs(t)
		if imported {
			f.imageBoot = "disk"
		}
		noInterrupts(t)
		t.Setenv("HOME", t.TempDir())
		var out, errb bytes.Buffer
		if rc := tryCmd([]string{"-json", "-image", "work", trialPolicy(t, workPolicy), "--", "true"}, strings.NewReader(""), &out, &errb); rc != 0 {
			t.Fatalf("rc %d\n%s", rc, errb.String())
		}
		p, err := policy.Parse([]byte(f.started.Policy))
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		json.Unmarshal(out.Bytes(), &got)
		wantMode, wantDisk := "", "none"
		if imported {
			wantMode, wantDisk = policy.DiskEphemeral, "removed"
		}
		if p.Boot.Disk != wantMode || got["disk"] != wantDisk || got["removed"] != true {
			t.Fatalf("imported %v: boot.disk %q, result %v", imported, p.Boot.Disk, got)
		}
	}
}

// A3 follow-up: a -t limit that ends the ssh child is no evidence about the
// guest. The exit record decides: a guest status of 124 is a result, a
// record written as the limit ended is the command's status, and no record
// is an unconfirmed timeout with a null exit code. A record that is not one
// status line is not trusted.
func TestTryOverSSHTimeLimitNeedsTheRecord(t *testing.T) {
	ssh := strings.Replace(workPolicy, `"host_exec":true`, `"listen":[{"port":22,"from":["host"]}]`, 1)
	for _, c := range []struct {
		name               string
		hang, record       bool
		recordText         string
		jsonRC, textRC     int
		ran, timed, unconf bool
		exitCode           any
	}{
		{"guest exit 124", false, true, "124\n", 0, 124, true, false, false, float64(124)},
		{"record written as the limit ended", true, true, "3\n", 0, 3, true, false, false, float64(3)},
		{"limit before delivery", true, false, "", 1, 124, false, true, true, nil},
		{"oversized record", false, true, strings.Repeat("7", 40) + "\n", 1, 1, false, false, true, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, asJSON := range []bool{true, false} {
				newFakeVMs(t)
				noInterrupts(t)
				t.Setenv("HOME", t.TempDir())
				oldRun, oldWait := selfRun, sshWait
				sshWait = func(string, string, int, time.Duration, io.Writer, string) bool { return true }
				written := false
				selfRun = func(ctx context.Context, args []string, _ io.Reader, stdout, _ io.Writer) (int, error) {
					switch line := args[len(args)-1]; {
					case strings.HasPrefix(line, "( "):
						written = c.record
						if c.hang {
							<-ctx.Done()
							return 124, nil
						}
						return 0, nil
					case strings.HasPrefix(line, "cat "):
						if !written {
							return 1, nil
						}
						fmt.Fprint(stdout, c.recordText)
						return 0, nil
					}
					return 0, nil
				}
				t.Cleanup(func() { selfRun, sshWait = oldRun, oldWait })
				args := []string{"-t", "1", "-image", "work", trialPolicy(t, ssh), "--", "task"}
				if asJSON {
					args = append([]string{"-json"}, args...)
				}
				var out, errb bytes.Buffer
				rc := tryCmd(args, strings.NewReader(""), &out, &errb)
				if !asJSON {
					if rc != c.textRC {
						t.Fatalf("text rc %d, want %d\n%s", rc, c.textRC, errb.String())
					}
					continue
				}
				var got map[string]any
				if err := json.Unmarshal(out.Bytes(), &got); err != nil {
					t.Fatalf("rc %d: %v\n%s", rc, err, errb.String())
				}
				if rc != c.jsonRC || got["ran"] != c.ran || got["timed_out"] != c.timed || got["unconfirmed"] != c.unconf || got["exit_code"] != c.exitCode {
					t.Fatalf("rc %d, want %d; %v", rc, c.jsonRC, got)
				}
			}
		})
	}
}

// A2 follow-up: the disk state comes from a lookup of this disk, never from the
// VM's absence. A disk still listed after the stop is kept, with a failed
// cleanup; an unreadable list is unknown; an image of unknown kind is
// checked the same way, also with -keep.
func TestTryDiskStateNeedsTheDiskList(t *testing.T) {
	for _, c := range []struct {
		name              string
		imported, noImage bool
		keep              bool
		leftover          bool
		diskErr           string
		disk              string
		removed           bool
		rc                int
	}{
		{"imported, deleted", true, false, false, false, "", "removed", true, 0},
		{"imported, deletion failed", true, false, false, true, "", "kept", false, 1},
		{"imported, list unreadable", true, false, false, false, "denied", "unknown", false, 1},
		{"unknown image, no disk", false, true, false, false, "", "none", true, 0},
		{"unknown image, kept VM with a disk", false, true, true, true, "", "kept", false, 0},
		{"unknown image, kept VM, list unreadable", false, true, true, false, "denied", "unknown", false, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeVMs(t)
			if c.imported {
				f.imageBoot = "disk"
			}
			f.noImage, f.diskErr, f.leftover = c.noImage, c.diskErr, c.leftover
			noInterrupts(t)
			t.Setenv("HOME", t.TempDir())
			args := []string{"-json", "-image", "work", trialPolicy(t, workPolicy), "--", "true"}
			if c.keep {
				args = append([]string{"-keep"}, args...)
			}
			var out, errb bytes.Buffer
			rc := tryCmd(args, strings.NewReader(""), &out, &errb)
			var got map[string]any
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatalf("%v\n%s", err, errb.String())
			}
			if rc != c.rc || got["disk"] != c.disk || got["removed"] != c.removed {
				t.Fatalf("rc %d, want %d; %v", rc, c.rc, got)
			}
			if !f.did("disks") {
				t.Error("the disk was not looked up")
			}
		})
	}
}

// A7 follow-up: the readiness check reads the daemon's reply codes. A boot
// replaced between the VM list and the check is stopped, not a refusal; a
// denied check is not allowed.
func TestWaitExecTellsAReplacedBootFromARefusal(t *testing.T) {
	for _, c := range []struct {
		name      string
		changed   bool
		checkCode string
		reason    string
	}{
		{"replaced after the list", true, "", execWaitChanged},
		{"denied", false, proto.CodeDenied, execWaitOff},
		{"ready", false, "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFakeVMs(t)
			f.running = &helperipc.VMInfo{Name: "job", Instance: "i1", State: "running"}
			f.execChanged, f.checkCode = c.changed, c.checkCode
			err := waitExec("job", "i1", 2*time.Second)
			if got := execWaitReason(err); c.reason == "" && err != nil || c.reason != "" && got != c.reason {
				t.Fatalf("reason %q, want %q: %v", got, c.reason, err)
			}
		})
	}
}

// The wait can end during a check. The user then reads that the VM did not
// become ready, not that a socket was not read in time.
func TestWaitExecEndsDuringACheck(t *testing.T) {
	f := newFakeVMs(t)
	f.running = &helperipc.VMInfo{Name: "job", Instance: "i1", State: "running"}
	f.noCheck = true
	err := waitExec("job", "i1", 200*time.Millisecond)
	if execWaitReason(err) != execWaitTimeout || !strings.Contains(err.Error(), "job did not accept commands within 200ms (no agent reply)") {
		t.Fatalf("%v", err)
	}
}

func TestTrialWaitExplainsCleanup(t *testing.T) {
	for _, keep := range []bool{false, true} {
		t.Run(fmt.Sprintf("keep=%t", keep), func(t *testing.T) {
			newFakeVMs(t)
			noInterrupts(t)
			t.Setenv("HOME", t.TempDir())
			ssh := strings.Replace(workPolicy, `"host_exec":true`, `"listen":[{"port":22,"from":["host"]}]`, 1)
			oldRun, oldWait := selfRun, sshWait
			t.Cleanup(func() { selfRun, sshWait = oldRun, oldWait })
			selfRun = fakeSSHGuest(0, true, 0)
			var hint string
			sshWait = func(_ string, _ string, _ int, _ time.Duration, _ io.Writer, h string) bool { hint = h; return true }
			args := []string{"-image", "work", trialPolicy(t, ssh), "--", "true"}
			want := "removing the temporary VM"
			if keep {
				args = append([]string{"-keep"}, args...)
				want = "leaves the VM running"
			}
			var errb bytes.Buffer
			rc := tryCmd(args, strings.NewReader(""), io.Discard, &errb)
			if rc != 0 || !strings.Contains(hint, "Press Ctrl-C") || !strings.Contains(hint, want) {
				t.Fatalf("rc %d, hint %q, stderr %s", rc, hint, errb.String())
			}
		})
	}
}

// A disk whose record cannot be read is never reported as removed, and the
// trial's JSON then says removed=false with a recovery message.
func TestTryDiskStateUnreadable(t *testing.T) {
	for _, c := range []struct {
		name string
		resp helperipc.Response
		err  error
		want string
	}{
		{"absent", helperipc.Response{}, nil, "removed"},
		{"kept", helperipc.Response{Disks: []helperipc.DiskInfo{{Name: "t", Ephemeral: true}}}, nil, "kept"},
		{"persistent replacement", helperipc.Response{Disks: []helperipc.DiskInfo{{Name: "t"}}}, nil, "unknown"},
		{"unreadable", helperipc.Response{Disks: []helperipc.DiskInfo{{Name: "t", Unreadable: true}}}, nil, "unknown"},
		{"lookup failed", helperipc.Response{Error: "no"}, nil, "unknown"},
		{"daemon down", helperipc.Response{}, errors.New("down"), "unknown"},
		{"other disk", helperipc.Response{Disks: []helperipc.DiskInfo{{Name: "u", Unreadable: true}}}, nil, "removed"},
	} {
		var asked helperipc.Request
		be := func(req helperipc.Request) (*helperipc.Response, error) {
			asked = req
			r := c.resp
			return &r, c.err
		}
		if got := diskStateOf(be, "t", true, "removed"); got != c.want || asked.Name != "t" {
			t.Errorf("%s: %s (asked %+v)", c.name, got, asked)
		}
	}
	j := &tryJob{name: "t", instance: "i1"}
	if h := j.recovery(tryCleanup{VM: "removed", Vault: "none"}, "unknown", false); !strings.Contains(h, "could not verify removal of the temporary disk") {
		t.Errorf("hint %q", h)
	}
}

// Without the trial's own IDs, the hint suggests inspection only, never a
// command that acts on whatever now has the name.
func TestTryRecoveryNeedsIDs(t *testing.T) {
	j := &tryJob{name: "t", instance: "i1", vaultID: "v1"}
	h := j.recovery(tryCleanup{VM: "stopped", Vault: "kept", Err: errors.New("x")}, "none", false)
	if !strings.Contains(h, "scuro rm -instance i1 t") || !strings.Contains(h, "scuro vault rm -id v1 t") || strings.Contains(h, "-y") {
		t.Errorf("with IDs: %q", h)
	}
	j = &tryJob{name: "t"}
	h = j.recovery(tryCleanup{VM: "stopped", Vault: "kept", Err: errors.New("x")}, "none", false)
	if strings.Contains(h, "scuro rm") || strings.Contains(h, "vault rm") || !strings.Contains(h, "ps -a") {
		t.Errorf("without IDs: %q", h)
	}
}
