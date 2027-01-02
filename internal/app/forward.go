package app

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/proto"
	"scuro/internal/term"
)

type ForwardArgs struct {
	Name       string
	Port       int
	Listen     string
	KeyFile    string
	Raw        bool
	Background bool
}

// ForwardCheckHint explains the router's probe result in both user interfaces.
// A daemon that gives the reason in words needs no hint.
func ForwardCheckHint(code, text string) string {
	if code == proto.CodeDenied && text != "" && !strings.HasSuffix(text, ": "+code) {
		return ""
	}
	return map[string]string{
		proto.CodeDenied:             "Check that you own the running VM and its listen rule allows host access to this port",
		proto.CodeConnectFailed:      "Check that the guest agent is ready: scuro ps",
		proto.CodeServiceUnavailable: "The guest agent could not connect to the service on guest loopback",
		proto.CodeUnconfirmed:        "The guest did not confirm the socket check. Check the service directly or use a current guest image",
		proto.CodeRateLimited:        "Too many streams to this VM. Retry when a stream closes",
	}[code]
}

// ForwardUnit names the systemd user service for a background forward.
func ForwardUnit(name, port string) (string, error) {
	if !policy.ValidName(name) {
		return "", fmt.Errorf("bad VM name %q", name)
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return "", fmt.Errorf("bad port %q", port)
	}
	return "scuro-forward-" + name + "-" + port + ".service", nil
}

// ForwardRunArgv starts this same command, in the foreground, under systemd.
// Nothing here goes through a shell. --collect leaves no failed unit behind.
// Type=notify makes systemd-run wait until the forward listens.
func ForwardRunArgv(self, unit string, a ForwardArgs) []string {
	argv := []string{
		"/usr/bin/systemd-run", "--user", "--quiet", "--collect", "--property=Type=notify", "--unit=" + unit,
		self, "forward", a.Name, strconv.Itoa(a.Port), "-listen", a.Listen, "-key-file", a.KeyFile,
	}
	if a.Raw {
		argv = append(argv, "-raw")
	}
	return argv
}

func ForwardBackground(a ForwardArgs, stdout, stderr io.Writer) int {
	unit, err := ForwardUnit(a.Name, strconv.Itoa(a.Port))
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 2
	}
	self, err := os.Executable()
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	return startForward(unit, a, stdout, stderr, func() int {
		return RunTool(stdout, stderr, ForwardRunArgv(self, unit, a)...)
	})
}

// startForward starts the unit with run, which returns when the forward listens
// or has ended. The key file of a running forward to the same port stays.
func startForward(unit string, a ForwardArgs, stdout, stderr io.Writer, run func() int) int {
	if rc := run(); rc != 0 {
		term.UIErr(stderr, fmt.Sprintf("The forward to %s:%d did not start", a.Name, a.Port), "View the log: journalctl --user -u "+unit+" -e")
		return 1
	}
	term.UIOK(stdout, "Started a background forward from %s to %s:%d", a.Listen, a.Name, a.Port)
	if !a.Raw {
		term.UIRows(stdout, [2]string{"Key file", a.KeyFile})
	}
	return 0
}

func RunTool(stdout, stderr io.Writer, argv ...string) int {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, stdout, stderr
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	return 0
}

// LostReplyError: the service got the request, and no reply arrived. The outcome of
// the request is unknown.
type LostReplyError struct{ Err error }

func (e *LostReplyError) Error() string { return e.Err.Error() }
func (e *LostReplyError) Unwrap() error { return e.Err }

// DialStream sends req to the daemon and, if it accepts, returns the
// connection: what follows on it is the stream the op sets up.
func DialStream(socket string, req helperipc.Request) (net.Conn, error) {
	c, _, err := dialStream(socket, req)
	return c, err
}

// dialStream is DialStream with the opening reply.
func dialStream(socket string, req helperipc.Request) (net.Conn, *helperipc.Response, error) {
	c, err := net.DialTimeout("unix", socket, 5*time.Second)
	if err != nil {
		return nil, nil, &DaemonDialError{socket: socket, Err: err}
	}
	c.SetDeadline(time.Now().Add(30 * time.Second))
	if err := proto.WriteMax(c, daemon.TypeRequest, req, helperipc.MaxFrame); err != nil {
		c.Close()
		return nil, nil, err
	}
	var resp helperipc.Response
	if err := daemon.ReadCLIResponse(c, &resp); err != nil {
		c.Close()
		if !errors.Is(err, daemon.ErrCLIUserDenied) {
			err = &LostReplyError{err}
		}
		return nil, nil, err
	}
	if resp.Error != "" {
		c.Close()
		return nil, nil, errors.New(resp.Error)
	}
	c.SetDeadline(time.Time{})
	return c, &resp, nil
}
