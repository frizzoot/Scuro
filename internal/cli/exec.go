package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
	"scuro/internal/term"
)

var execUsage = SynopsisOf("exec")

// execMaxCapture is how much of each of stdout and stderr -json keeps.
const execMaxCapture = 4 << 20

// execCmd runs a command in a VM through its guest agent. The VM's policy must
// have network.host_exec on. The command runs as the workload's unprivileged
// user, with the workload's restrictions, except in a machine whose root is its
// vault (the debian image), where it runs as root.
func execCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return execInstance(context.Background(), args, stdin, stdout, stderr, "")
}

// execInstance is execCmd in one boot of the VM: expected is its instance ID, or
// "" for whichever runs. The end of ctx ends the command in the VM.
func execInstance(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, expected string) int {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, execUsage); WriteFlags(stderr, fs) }
	dir := fs.String("dir", "", "working directory in the VM (absolute; default: the workload's)")
	var env stringList
	fs.Var(&env, "env", "extra KEY=VALUE for the command (repeat)")
	secs := fs.Int("t", 0, "stop the command after this many seconds (0: no limit)")
	maxBytes := fs.Int64("max-bytes", 0, "stop if guest stdout exceeds this many bytes")
	noStdin := fs.Bool("no-stdin", false, "do not read stdin; the command gets an empty stdin")
	asJSON := fs.Bool("json", false, "wait, then print the exit code and output as JSON")
	wait := fs.Int("wait", 0, "with -check, wait this many seconds for the guest agent on this VM instance to accept commands")
	check := fs.Bool("check", false, "check whether the VM can accept commands without starting one")
	tty := fs.Bool("tty", false, "give the command a terminal. Without COMMAND, open a shell. With -check, check whether the VM can do this")
	instance := fs.String("instance", "", "use only the VM instance with this ID")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if flagGiven(fs, "max-bytes") && (*maxBytes <= 0 || *check) {
		term.UIErr(stderr, "Use -max-bytes with a command and a positive byte count")
		return 2
	}
	if flagGiven(fs, "instance") {
		if !validInstance(*instance) || expected != "" && expected != *instance {
			fmt.Fprint(stderr, execUsage)
			return 2
		}
		expected = *instance
	}
	if *tty && !*check && (*asJSON || *noStdin || *maxBytes != 0) {
		term.UIErr(stderr, "A command with -tty has no -json, -no-stdin or -max-bytes")
		return 2
	}
	if *wait < 0 || *wait > 3600 || !*check && *wait != 0 {
		fmt.Fprint(stderr, execUsage)
		return 2
	}
	if *check {
		if len(rest) != 1 || *dir != "" || len(env) != 0 || *secs != 0 || *noStdin {
			fmt.Fprint(stderr, execUsage)
			return 2
		}
		m, ok := vmArg(rest[0], stderr)
		if !ok {
			return 1
		}
		var size *proto.ExecSize
		if *tty {
			size = &proto.ExecSize{Cols: 80, Rows: 24}
		}
		return checkExec(m.Name, expected, time.Duration(*wait)*time.Second, size, *asJSON, stdout, stderr)
	}
	if len(rest) > 1 && rest[1] == "--" {
		rest = append(rest[:1:1], rest[2:]...)
	}
	if *tty && len(rest) == 1 {
		rest = append(rest, execShell...)
	}
	if len(rest) < 2 || *secs < 0 {
		fmt.Fprint(stderr, execUsage)
		return 2
	}
	in, out, isTTY := terminalFiles(stdin, stdout)
	if *tty && !isTTY {
		term.UIErr(stderr, "Cannot open a terminal session. The input and the output must be a terminal")
		return 1
	}
	m, ok := vmArg(rest[0], stderr)
	if !ok {
		return 1
	}
	name := m.Name
	req := &proto.ExecRequest{Kind: proto.ExecRun, Argv: rest[1:], Dir: *dir, Env: env}
	if *tty {
		size := terminalSize(out)
		req.Kind, req.Size = proto.ExecTTY, &size
		req.Env = append(terminalEnv(os.Getenv("TERM"), os.Getenv("COLORTERM")), env...)
	}
	if err := req.Validate(); err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 2
	}
	conn, err := dialExecInstance(app.DaemonSocket, name, req, expected)
	if reportDaemonDial(stderr, err) {
		return 1
	}
	if err != nil {
		term.UIErr(stderr, term.ErrText(err), execHint(err))
		return 1
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	if *noStdin {
		stdin = nil
	}
	timeout := time.Duration(*secs) * time.Second
	if !*asJSON {
		var code int32
		var timedOut bool
		if *tty {
			code, timedOut, err = runTerminalSession(conn, in, out, timeout)
		} else {
			so, se := guestOutput(stdout), guestOutput(stderr)
			code, timedOut, err = runExecSession(conn, stdin, limitStdout(so, *maxBytes), se, timeout)
			restoreTerminal(so)
			restoreTerminal(se)
		}
		if errors.Is(err, errLeftTerminal) {
			fmt.Fprintf(stderr, "Left the session in %s. Its programs are stopped.\n", name)
			return 1
		}
		if err != nil {
			term.UIErr(stderr, term.ErrText(err))
			return 1
		}
		if timedOut {
			return 124
		}
		return exitStatus(code)
	}
	so, se := &capped{max: execMaxCapture}, &capped{max: execMaxCapture}
	code, timedOut, err := runExecSession(conn, stdin, limitStdout(so, *maxBytes), se, timeout)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	if timedOut {
		code = 124
	}
	return writeJSONObject(stdout, stderr, map[string]any{
		"name": name, "exit_code": exitStatus(code), "timed_out": timedOut,
		"stdout": so.String(), "stderr": se.String(), "truncated": so.cut || se.cut,
	})
}

// Count raw bytes before terminal filtering or JSON capture. The session
// closes the connection on a sink error, including a limit reached mid-frame.
type stdoutBudget struct {
	dst       io.Writer
	remaining int64
}

func limitStdout(dst io.Writer, limit int64) io.Writer {
	if limit == 0 {
		return dst
	}
	return &stdoutBudget{dst, limit}
}

func (b *stdoutBudget) Write(p []byte) (int, error) {
	allowed := min(int64(len(p)), b.remaining)
	n, err := b.dst.Write(p[:allowed])
	b.remaining -= int64(n)
	if err == nil && int64(n) == allowed && n < len(p) {
		err = errors.New("output exceeded -max-bytes")
	}
	return n, err
}

// guestOutput is where the output of a command in a VM goes. A terminal gets it
// through the filter of scuro console, because a control sequence can write
// the clipboard or make the terminal type a reply. A file or a pipe gets every
// byte unchanged.
func guestOutput(w io.Writer) io.Writer {
	if term.IsTTY(w) {
		return newConsoleFilter(w)
	}
	return w
}

// checkExec asks the agent whether it takes commands, or with a size whether it
// can also give one a terminal.
func checkExec(name, expected string, wait time.Duration, size *proto.ExecSize, asJSON bool, stdout, stderr io.Writer) int {
	if !helperipc.ValidImageName(name) {
		term.UIErr(stderr, fmt.Sprintf("%q is not a VM name", name))
		return 2
	}
	var err error
	if wait == 0 {
		req := helperipc.Request{Op: helperipc.OpExec, Name: name, ExpectedInstance: expected, Exec: &proto.ExecRequest{Kind: proto.ExecCheck, Size: size}}
		var resp *helperipc.Response
		if resp, err = daemon.CallTimeout(app.DaemonSocket, req, 30*time.Second); err == nil && resp.Error != "" {
			reason := execRefusalReason(resp)
			if reason == "" {
				reason = execWaitTimeout
			}
			err = &execWaitError{reason, errors.New(resp.Error)}
		}
	} else {
		err = waitExecSize(name, expected, wait, size)
	}
	if err != nil {
		term.UIErr(stderr, term.ErrText(err), execHint(err))
		if asJSON {
			writeJSONObject(stdout, stderr, map[string]any{"name": name, "ready": false, "reason": execWaitReason(err)})
		}
		return 1
	}
	if asJSON {
		return writeJSONObject(stdout, stderr, map[string]any{"name": name, "ready": true})
	}
	term.UIOK(stdout, "%s is ready for guest commands", name)
	return 0
}

func exitStatus(code int32) int {
	if code < 0 || code > 255 {
		return 1
	}
	return int(code)
}

func execHint(err error) string {
	if strings.Contains(err.Error(), proto.MsgHostExecOff) {
		return `If you trust the host to run commands in this VM, set "host_exec": true inside the existing network object. Review the change with scuro policy apply -dry-run VM FILE`
	}
	return ""
}

// dialExec asks the daemon for an exec session in the VM. When it returns
// without error the connection carries exec frames.
func dialExecInstance(socket, name string, req *proto.ExecRequest, expected string) (net.Conn, error) {
	conn, err := app.DialStream(socket, helperipc.Request{Op: helperipc.OpExec, Name: name, Exec: req, ExpectedInstance: expected})
	if lost := (*app.LostReplyError)(nil); errors.As(err, &lost) {
		err = errors.New("exec in " + name + ": " + proto.LostExecReply("the service", req.Kind))
	}
	return conn, err
}

// runExecSession sends stdin to the command, copies its output, and returns its
// exit status. A timeout closes the session, which makes the agent kill the
// command.
func runExecSession(conn net.Conn, stdin io.Reader, stdout, stderr io.Writer, timeout time.Duration) (code int32, timedOut bool, err error) {
	go sendExecInput(conn, stdin)
	return readExecSession(conn, stdout, stderr, timeout)
}

// sendExecInput sends stdin to the command, and its end.
func sendExecInput(conn net.Conn, stdin io.Reader) {
	frames := proto.ExecFrameWriter{W: conn}
	if stdin == nil {
		frames.WriteFrame(proto.ExecStdinEOF, nil)
		return
	}
	buf := make([]byte, proto.MaxExecChunk)
	for {
		n, rerr := stdin.Read(buf)
		if n > 0 {
			if frames.WriteFrame(proto.ExecStdin, buf[:n]) != nil {
				return
			}
		}
		if rerr != nil {
			frames.WriteFrame(proto.ExecStdinEOF, nil)
			return
		}
	}
}

// errExitLost is the end of a session without the exit status of its command.
var errExitLost = errors.New("the connection closed before Scuro received the exit status. The command may have finished. Check its effects before running it again")

// readExecSession copies the output of the command until it ends.
func readExecSession(conn net.Conn, stdout, stderr io.Writer, timeout time.Duration) (code int32, timedOut bool, err error) {
	var mu sync.Mutex
	done, expired := false, false
	if timeout > 0 {
		t := time.AfterFunc(timeout, func() {
			mu.Lock()
			expired = !done
			mu.Unlock()
			conn.Close()
		})
		defer t.Stop()
	}
	out := proto.ExecFrameReader{R: conn}
	for {
		ch, data, rerr := out.ReadFrame()
		if rerr != nil {
			mu.Lock()
			to := expired
			mu.Unlock()
			if to {
				return 0, true, nil
			}
			return 0, false, errExitLost
		}
		switch ch {
		case proto.ExecStdout, proto.ExecStderr:
			dst, stream := stdout, "stdout"
			if ch == proto.ExecStderr {
				dst, stream = stderr, "stderr"
			}
			n, err := dst.Write(data)
			if err == nil && n != len(data) {
				err = io.ErrShortWrite
			}
			if err != nil {
				// Finish the session when the sink rejects output. In particular,
				// an archive validator can stop a guest producer at its limit.
				conn.Close()
				return 0, false, fmt.Errorf("write guest %s: %w", stream, err)
			}
		case proto.ExecExit:
			mu.Lock()
			done = true
			mu.Unlock()
			c, perr := proto.ParseExecStatus(data)
			if perr != nil {
				return 0, false, perr
			}
			return c, false, nil
		}
	}
}

// capped keeps the first max bytes written and notes that it dropped the rest.
type capped struct {
	b   bytes.Buffer
	max int
	cut bool
}

func (c *capped) Write(p []byte) (int, error) {
	n := len(p)
	if room := c.max - c.b.Len(); room < n {
		c.cut = true
		p = p[:max(room, 0)]
	}
	c.b.Write(p)
	return n, nil
}

// String returns the captured text, cut at a character boundary.
func (c *capped) String() string {
	b := c.b.Bytes()
	for len(b) > 0 && !utf8.Valid(b) && c.cut {
		b = b[:len(b)-1]
	}
	return string(b)
}

// stringList is a repeatable string flag.
type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

// Why a VM is not command-ready, as waitExec reports it in an execWaitError.
const (
	execWaitOff     = "not_allowed" // no agent, commands switched off, or refused
	execWaitChanged = "stopped"     // the VM stopped or another boot took the name
	execWaitTimeout = "not_ready"   // no answer within the wait, or no daemon
	// The guest agent is older than this host and cannot answer the check.
	execWaitUnsupported = "unsupported"
)

// execWaitError is why waitExec gave up, in words and as one of the
// execWait reasons, so a caller never parses the words.
type execWaitError struct {
	reason string
	err    error
}

func (e *execWaitError) Error() string { return e.err.Error() }
func (e *execWaitError) Unwrap() error { return e.err }

// execWaitReason is the reason of an error from waitExec: "" for nil.
func execWaitReason(err error) string {
	var w *execWaitError
	switch {
	case err == nil:
		return ""
	case errors.As(err, &w):
		return w.reason
	}
	return execWaitTimeout
}

// execRefusalReason is why a check was refused, or "" when a later one can work.
// A replaced or stopped boot comes first: it is not a refusal, and a policy
// change would not help. An older agent does not learn the check by waiting.
func execRefusalReason(resp *helperipc.Response) string {
	switch {
	case resp.ExecCode == proto.CodeInstanceChanged || resp.ExecCode == proto.CodeStopped:
		return execWaitChanged
	case resp.ExecCode == proto.CodeUnsupported:
		return execWaitUnsupported
	case resp.ExecCode == proto.CodeBadRequest || resp.ExecCode == proto.CodeDenied || strings.Contains(resp.Error, proto.MsgHostExecOff):
		return execWaitOff
	}
	return ""
}

// waitExec waits until the VM takes commands.
func waitExec(name, expected string, wait time.Duration) error {
	return waitExecSize(name, expected, wait, nil)
}

// waitExecSize is waitExec, or with a size it waits until the VM can also give
// a command a terminal. It never reads stdin. Bind every probe to the first observed boot,
// and share one deadline between the inventory and all agent round trips.
// The probe is the agent's own check, which runs no program in the guest.
func waitExecSize(name, expected string, wait time.Duration, size *proto.ExecSize) error {
	deadline := time.Now().Add(wait)
	fail := func(reason string, err error) error { return &execWaitError{reason: reason, err: err} }
	list, err := daemon.CallTimeout(app.DaemonSocket, helperipc.Request{Op: helperipc.OpList, SkipHealth: true}, wait)
	if err != nil {
		return fail(execWaitTimeout, err)
	}
	if list.Error != "" {
		return fail(execWaitTimeout, errors.New(list.Error))
	}
	v, ok := app.VMOfName(list.VMs, name)
	if !ok || v.Instance == "" || expected != "" && expected != v.Instance {
		return fail(execWaitChanged, fmt.Errorf("%s stopped or changed. Read its log: scuro logs -n 20 %s", name, name))
	}
	if v.NoAgent || v.ExecState == "disabled" || v.State == helperipc.StatePaused {
		return fail(execWaitOff, fmt.Errorf("commands unavailable for %s. Check its guest agent, running state and network.host_exec", name))
	}
	req := helperipc.Request{Op: helperipc.OpExec, Name: name, ExpectedInstance: v.Instance, Exec: &proto.ExecRequest{Kind: proto.ExecCheck, Size: size}}
	last := "no agent reply"
	delay := 50 * time.Millisecond
	for time.Until(deadline) > 0 {
		resp, err := daemon.CallTimeout(app.DaemonSocket, req, time.Until(deadline))
		if errors.Is(err, os.ErrDeadlineExceeded) {
			break // the wait ended during this probe
		}
		if err != nil {
			return fail(execWaitTimeout, err)
		}
		if resp.Error == "" {
			return nil
		}
		last = resp.Error
		switch reason := execRefusalReason(resp); reason {
		case "":
		case execWaitUnsupported:
			return fail(reason, errors.New(last))
		default:
			return fail(reason, fmt.Errorf("%s. Read its log: scuro logs -n 20 %s", last, name))
		}
		time.Sleep(min(delay, time.Until(deadline)))
		delay = min(delay*2, time.Second)
	}
	return fail(execWaitTimeout, fmt.Errorf("%s did not accept commands within %s (%s). Read its log: scuro logs -n 20 %s", name, wait, last, name))
}
