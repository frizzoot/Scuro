package peer

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

// SSHScheme starts the address of a peer that is reached through the ssh
// service already running on it, instead of a port of its own:
// ssh://USER@HOST[:PORT]. The same pinned TLS link runs inside the ssh channel,
// so ssh only carries the bytes and decides nothing about who is trusted.
const SSHScheme = "ssh://"

// SSHTarget is a parsed ssh address.
type SSHTarget struct {
	User, Host, Port string
}

// sshLabelRE is one part of a host name between dots.
var sshLabelRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,62}$`)

var sshUserRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9._-]{0,31}$`)

// ParseSSH parses ssh://USER@HOST[:PORT]. A user is required: the account on
// the other host holds the restricted key that runs `scuro peer-stdio`.
func ParseSSH(addr string) (SSHTarget, error) {
	var t SSHTarget
	u, err := url.Parse(addr)
	if err != nil || u.Scheme != "ssh" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return t, fmt.Errorf("%q is not an ssh address like ssh://USER@HOST", addr)
	}
	if u.User == nil || !sshUserRE.MatchString(u.User.Username()) {
		return t, fmt.Errorf("%q needs a user name, like ssh://USER@HOST", addr)
	}
	if _, set := u.User.Password(); set {
		return t, errors.New("an ssh address cannot hold a password")
	}
	host := u.Hostname()
	if !validSSHHost(host) {
		return t, fmt.Errorf("%q has no usable host. Use an IP address or a name of letters, digits, dots, - and _", addr)
	}
	port := u.Port()
	if port != "" {
		n := 0
		for _, c := range port {
			if c < '0' || c > '9' {
				n = -1
				break
			}
			n = n*10 + int(c-'0')
			if n > 65535 {
				n = -1
				break
			}
		}
		if n < 1 {
			return t, fmt.Errorf("%q has a bad port", addr)
		}
	}
	return SSHTarget{User: u.User.Username(), Host: host, Port: port}, nil
}

// validSSHHost accepts an IP address or a host name (or an alias of the ssh
// configuration) in plain characters. ssh can put the host into a command, such
// as a ProxyCommand with %h, so nothing with a meaning to a shell or to ssh may
// pass.
func validSSHHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == "" || sshLabelRE.MatchString(ip.Zone())
	}
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if !sshLabelRE.MatchString(label) {
			return false
		}
	}
	return true
}

// SSHConfig says how to run the ssh client for ssh:// peers.
type SSHConfig struct {
	Bin     string   // the ssh client (default "ssh")
	KeyPath string   // private key of this host's restricted peer key
	Env     []string // extra environment for the client (tests)
}

// SSH is the ssh client setup the daemon uses; the daemon sets KeyPath.
var SSH = SSHConfig{Bin: "ssh"}

// args returns the ssh command line. The host key is not checked and no
// known_hosts file is kept: what authenticates the other host is the pinned
// key in the TLS session inside the channel, and the ssh login sends only
// this host's public key.
func (c SSHConfig) args(t SSHTarget) []string {
	a := []string{
		"-T", "-F", "/dev/null",
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=10",
		"-o", "ServerAliveInterval=30",
		"-o", "StrictHostKeyChecking=no",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "LogLevel=ERROR",
		"-o", "IdentitiesOnly=yes",
		"-o", "ClearAllForwardings=yes",
		"-i", c.KeyPath,
		"-l", t.User,
	}
	if t.Port != "" {
		a = append(a, "-p", t.Port)
	}
	// The other host's key is restricted to a forced command, so this
	// argument is only a placeholder that ssh requires.
	return append(a, "--", t.Host, "scuro")
}

// tail keeps the last few bytes written to it: what ssh says when it fails.
type tail struct {
	mu  sync.Mutex
	buf []byte
}

const tailMax = 2048

func (t *tail) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > tailMax {
		t.buf = t.buf[len(t.buf)-tailMax:]
	}
	return len(p), nil
}

// line returns the last non-empty line, printable characters only.
func (t *tail) line() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	var last string
	for _, l := range bytes.Split(t.buf, []byte{'\n'}) {
		s := strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return -1
			}
			return r
		}, string(l))
		if s = strings.TrimSpace(s); s != "" {
			last = s
		}
	}
	return last
}

// pipeConn is a net.Conn over the standard input and output of a command.
type pipeConn struct {
	cmd        *exec.Cmd
	in         *os.File
	out        *os.File
	errs       *tail
	errsDone   chan struct{}
	closeOnce  sync.Once
	local, rem net.Addr
}

type pipeAddr string

func (a pipeAddr) Network() string { return "ssh" }
func (a pipeAddr) String() string  { return string(a) }

func (c *pipeConn) Read(p []byte) (int, error)  { return c.out.Read(p) }
func (c *pipeConn) Write(p []byte) (int, error) { return c.in.Write(p) }

func (c *pipeConn) Close() error {
	c.closeOnce.Do(func() {
		c.in.Close()
		if c.cmd.Process != nil {
			c.cmd.Process.Kill()
		}
		c.out.Close()
		c.cmd.Wait()
	})
	return nil
}

// CloseWrite ends what the other side reads.
func (c *pipeConn) CloseWrite() error { return c.in.Close() }

func (c *pipeConn) LocalAddr() net.Addr  { return c.local }
func (c *pipeConn) RemoteAddr() net.Addr { return c.rem }

// The standard pipes are pollable OS files, with independent read/write
// deadlines. Updating a read deadline must never disable a pending write limit.
func (c *pipeConn) SetDeadline(t time.Time) error {
	return errors.Join(c.SetReadDeadline(t), c.SetWriteDeadline(t))
}
func (c *pipeConn) SetReadDeadline(t time.Time) error  { return c.out.SetReadDeadline(t) }
func (c *pipeConn) SetWriteDeadline(t time.Time) error { return c.in.SetWriteDeadline(t) }

// detail is what ssh printed before it failed, for an error message.
func (c *pipeConn) detail() string {
	select {
	case <-c.errsDone:
	case <-time.After(400 * time.Millisecond):
	}
	return c.errs.line()
}

// startPipe runs a command and returns a connection over its standard input
// and output. env nil means the caller's own environment.
func startPipe(bin string, args, env []string, remote string) (*pipeConn, error) {
	cmd := exec.Command(bin, args...)
	cmd.Env = env
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		in.Close()
		return nil, err
	}
	er, ew, err := os.Pipe()
	if err != nil {
		in.Close()
		out.Close()
		return nil, err
	}
	cmd.Stderr = ew
	if err := cmd.Start(); err != nil {
		in.Close()
		out.Close()
		er.Close()
		ew.Close()
		if errors.Is(err, exec.ErrNotFound) {
			return nil, errors.New("the ssh client is not installed (package openssh-client)")
		}
		return nil, err
	}
	ew.Close()
	c := &pipeConn{cmd: cmd, in: in.(*os.File), out: out.(*os.File), errs: &tail{}, errsDone: make(chan struct{}),
		local: pipeAddr("scuro"), rem: pipeAddr(remote)}
	go func() {
		io.Copy(c.errs, io.LimitReader(er, 1<<16))
		io.Copy(io.Discard, er)
		er.Close()
		close(c.errsDone)
	}()
	return c, nil
}

func (c SSHConfig) bin() string {
	if c.Bin == "" {
		return "ssh"
	}
	return c.Bin
}

// dialSSH starts the ssh client for addr and returns the connection to the
// bridge on the other host.
func dialSSH(addr string) (net.Conn, error) {
	t, err := ParseSSH(addr)
	if err != nil {
		return nil, err
	}
	if SSH.KeyPath == "" {
		return nil, errors.New("this host has no ssh key for peers (run scuro peer ssh-key)")
	}
	if _, err := os.Stat(SSH.KeyPath); err != nil {
		return nil, errors.New("this host has no ssh key for peers yet (run scuro peer ssh-key)")
	}
	env := append([]string{"PATH=" + os.Getenv("PATH"), "LC_ALL=C"}, SSH.Env...)
	return startPipe(SSH.bin(), SSH.args(t), env, addr)
}

// DialUserSSH runs the caller's own ssh client, with the caller's keys and
// configuration (and so its password and host key prompts), to run the command
// remote on the host at addr, and returns a connection over its input and
// output. It is how a pairing reaches a host that is not paired yet.
func DialUserSSH(addr, remote string) (net.Conn, error) {
	t, err := ParseSSH(addr)
	if err != nil {
		return nil, err
	}
	args := []string{"-T", "-l", t.User}
	if t.Port != "" {
		args = append(args, "-p", t.Port)
	}
	args = append(args, "--", t.Host, remote)
	env := os.Environ()
	env = append(env, SSH.Env...)
	return startPipe(SSH.bin(), args, env, addr)
}

// CarrierError adds what ssh printed to err, when c is an ssh channel.
func CarrierError(c net.Conn, err error) error { return carrierError(c, err) }

// dialCarrier opens the byte stream to p: an ssh channel to its ssh:// address.
// Direct TCP peers are not supported; an old entry says how to fix it.
func dialCarrier(ctx context.Context, p Peer) (net.Conn, error) { return openCarrier(ctx, p) }

// openCarrier is what dialCarrier calls. Tests replace it to run the link over
// loopback TCP; nothing else does.
var openCarrier = func(ctx context.Context, p Peer) (net.Conn, error) {
	if strings.HasPrefix(p.Address, SSHScheme) {
		return dialSSH(p.Address)
	}
	if p.Address == "" {
		return nil, fmt.Errorf("peer %s has no address: this host cannot call it (set one with scuro peer via %s ssh://USER@HOST)", p.Name, p.Name)
	}
	return nil, fmt.Errorf("peer %s is set to a direct TCP address, which is no longer supported: reach it over ssh with scuro peer via %s ssh://USER@HOST", p.Name, p.Name)
}

// carrierError adds what ssh printed to err, when c is an ssh channel.
func carrierError(c net.Conn, err error) error {
	if pc, ok := c.(*pipeConn); ok {
		if d := pc.detail(); d != "" {
			return fmt.Errorf("%w (ssh: %s)", err, d)
		}
	}
	return err
}
