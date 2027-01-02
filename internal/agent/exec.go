package agent

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"scuro/internal/policy"
	"scuro/internal/proto"
	"scuro/internal/workload"
)

// Exec lets the host run a command, or copy files, in the VM through the
// agent: no sshd, no network card, no login. The host's policy decides whether
// to ask (network.host_exec, checked by the router); the agent only checks that
// the request is from the host over the same authenticated channel as a clean
// stop, and that the VM has a workload identity to run as. The command runs as
// the workload's unprivileged user with the workload's restrictions (no new
// privileges, no capabilities), so it can do no more than the workload itself.
// A root-in-vault machine instead uses its ordinary root identity; the
// host-exec policy and authenticated channel still authorize it.

// execContext is the identity and environment commands run with.
type execContext struct {
	uid, gid int
	dir      string
	env      []string
	machine  bool // selected by the signed workload, never by an exec request
}

var execCtx atomic.Pointer[execContext]

// setExecContext records what the workload runs as, once it has started.
func setExecContext(w *workload.File, dir string, env []string) {
	execCtx.Store(&execContext{uid: w.UID, gid: w.GID, dir: dir, env: append([]string(nil), env...), machine: w.MachineRoot()})
}

// maxExecs bounds commands running at once.
const maxExecs = 8

var execSlots = make(chan struct{}, maxExecs)

// execDrain is how long output pipes get to close after the command exits (a
// background process it left behind may still hold them).
const execDrain = 2 * time.Second

// execSpec is a command ready to start.
type execSpec struct {
	argv     []string
	dir      string
	env      []string
	uid, gid int
	machine  bool
	size     *proto.ExecSize // of its terminal; nil: no terminal
}

// execProc is a started command.
type execProc struct {
	stdin          io.WriteCloser
	stdout, stderr io.ReadCloser        // no stderr with a terminal
	wait           func() int32         // blocks until exit; 128+signal when killed
	kill           func()               // kill the command and everything it started
	resize         func(proto.ExecSize) // nil without a terminal
}

// execProbe is how often an empty frame checks that the host is still there
// while the command does not take its input. Nothing reads the connection then.
var execProbe = 5 * time.Second // tests shorten it

// spawnExec starts a command. Tests replace it; init_linux's version applies
// the workload's restrictions.
var spawnExec = spawnProcess

// handleExec serves an exec request from the host on ServicePort.
func handleExec(c net.Conn, hdr proto.InboundHeader) {
	reply := func(code, msg string) {
		proto.Write(c, proto.TypeExecReply, proto.ConnectReply{Code: code, Message: msg})
	}
	if hdr.From != policy.PeerHost || hdr.Port != 0 || hdr.Exec == nil {
		return
	}
	ec := execCtx.Load()
	if ec == nil {
		reply(proto.CodeConnectFailed, "this VM has no workload to run commands as")
		return
	}
	req := hdr.Exec
	if err := req.Validate(); err != nil {
		reply(execRefusal(err), err.Error())
		return
	}
	if req.Kind == proto.ExecCheck {
		reply(proto.CodeOK, "")
		return
	}
	select {
	case execSlots <- struct{}{}:
		defer func() { <-execSlots }()
	default:
		reply(proto.CodeRateLimited, "too many commands running")
		return
	}
	spec, err := buildExecSpec(ec, req)
	if err != nil {
		reply(proto.CodeBadRequest, err.Error())
		return
	}
	p, err := spawnExec(spec)
	if err != nil {
		reply(proto.CodeConnectFailed, err.Error())
		return
	}
	outputs := map[byte]io.ReadCloser{proto.ExecStdout: p.stdout}
	if p.stderr != nil {
		outputs[proto.ExecStderr] = p.stderr
	}
	closeOutputs := func() {
		for _, out := range outputs {
			out.Close()
		}
	}
	defer p.stdin.Close()
	defer closeOutputs()
	reply(proto.CodeOK, "")
	c.SetDeadline(time.Time{})

	var wmu sync.Mutex
	frames := proto.ExecFrameWriter{W: c}
	send := func(ch byte, b []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		return frames.WriteFrame(ch, b)
	}
	pumped := make(chan struct{}, len(outputs))
	pump := func(r io.Reader, ch byte) {
		defer func() { pumped <- struct{}{} }()
		buf := make([]byte, proto.MaxExecChunk)
		for {
			n, err := r.Read(buf)
			if n > 0 && send(ch, buf[:n]) != nil {
				p.kill()
				return
			}
			if err != nil {
				return
			}
		}
	}
	for ch, out := range outputs {
		go pump(out, ch)
	}
	var writing atomic.Bool
	ended := make(chan struct{})
	defer close(ended)
	go func() {
		tick := time.NewTicker(execProbe)
		defer tick.Stop()
		for {
			select {
			case <-ended:
				return
			case <-tick.C:
				if writing.Load() && send(proto.ExecStdout, nil) != nil {
					p.kill()
					return
				}
			}
		}
	}()
	go func() {
		in := proto.ExecFrameReader{R: c}
		for {
			ch, data, err := in.ReadFrame()
			if err != nil { // the host went away: nothing is left to report to
				p.kill()
				return
			}
			switch ch {
			case proto.ExecStdin:
				writing.Store(true)
				p.stdin.Write(data)
				writing.Store(false)
			case proto.ExecStdinEOF:
				p.stdin.Close()
			case proto.ExecResize:
				if size, err := proto.ParseExecSize(data); err == nil && p.resize != nil {
					p.resize(size)
				}
			}
		}
	}()
	code := p.wait()
	timer := time.NewTimer(execDrain)
	defer timer.Stop()
	for left := len(outputs); left > 0; left-- {
		select {
		case <-pumped:
		case <-timer.C:
			closeOutputs()
			left = 0
		}
	}
	p.stdin.Close()
	send(proto.ExecExit, proto.ExecStatus(code))
	c.Close()
}

// buildExecSpec turns a request into a command: its environment, working
// directory and, for put and get, the agent's own file helper.
func buildExecSpec(ec *execContext, req *proto.ExecRequest) (execSpec, error) {
	dir := ec.dir
	if req.Dir != "" {
		dir = req.Dir
	}
	if dir == "" {
		dir = "/"
	}
	env := []string{"PATH=" + defaultPath, "HOME=" + ec.dir}
	if ec.machine {
		env = []string{systemPath, "HOME=/root"}
	}
	env = append(env, ProxyEnv...)
	env = append(env, TrustEnv...)
	env = append(env, SecretEnv...)
	env = append(env, translationEnv...)
	env = append(env, ec.env...)
	env = append(env, req.Env...)
	spec := execSpec{dir: dir, env: env, uid: ec.uid, gid: ec.gid, machine: ec.machine}
	if req.Kind == proto.ExecTTY {
		spec.size = req.Size
		if envValue(env, "LANG")+envValue(env, "LC_ALL")+envValue(env, "LC_CTYPE") == "" {
			spec.env = append(spec.env, "LANG=C.UTF-8") // a terminal shows UTF-8
		}
	}
	switch req.Kind {
	case proto.ExecPut, proto.ExecGet:
		verb := req.Kind
		if req.Kind == proto.ExecGet && req.Recursive {
			verb = "get-r"
		}
		// The running inode survives a root switch even though its original
		// installer pathname is no longer reachable. Do not use a program
		// from the mutable machine filesystem as the file-transfer helper.
		spec.argv = []string{"/proc/self/exe", "__file", verb, req.Path}
	default:
		path, err := lookPathIn(envValue(env, "PATH"), req.Argv[0])
		if err != nil {
			return spec, err
		}
		spec.argv = append([]string{path}, req.Argv[1:]...)
	}
	return spec, nil
}

const defaultPath = "/usr/local/bin:/usr/bin:/bin"

func envValue(env []string, key string) string {
	v := ""
	for _, e := range env {
		if k, val, ok := strings.Cut(e, "="); ok && k == key {
			v = val // the last one wins, as in a process environment
		}
	}
	return v
}

// lookPathIn finds name on the colon-separated path, or checks it if it has a slash.
func lookPathIn(path, name string) (string, error) {
	isExec := func(p string) bool {
		fi, err := os.Stat(p)
		return err == nil && fi.Mode().IsRegular() && fi.Mode().Perm()&0o111 != 0
	}
	if strings.Contains(name, "/") {
		if !filepath.IsAbs(name) {
			return "", errors.New("a command with a slash must be an absolute path")
		}
		if !isExec(name) {
			return "", errors.New(name + ": not found or not executable")
		}
		return name, nil
	}
	for _, d := range strings.Split(path, ":") {
		if d == "" || !filepath.IsAbs(d) {
			continue
		}
		if p := filepath.Join(d, name); isExec(p) {
			return p, nil
		}
	}
	return "", errors.New(name + ": command not found")
}

// execRefusal is the reply code for a request that fails Validate.
func execRefusal(err error) string {
	if errors.Is(err, proto.ErrUnknownKind) {
		return proto.CodeUnsupported
	}
	return proto.CodeBadRequest
}
