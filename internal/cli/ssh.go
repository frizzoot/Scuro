package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/proto"
	"scuro/internal/term"
)

var sshUsage = SynopsisOf("ssh")

// vmDomain is the suffix that names a VM to plain ssh, scp and rsync once
// `scuro ssh -setup` has run: ssh NAME.scuro.
const vmDomain = ".scuro"

// sshArgs is what `scuro ssh` was asked for.
type sshArgs struct {
	name, user, key string
	instance        string // the boot to connect to; "" for the one running now
	port            int
	check, stdio    bool
	config, setup   bool
	remove          bool
	forget, noPin   bool
	pinned, noWait  bool
	child           bool     // run ssh as a child even when the terminal check fails
	plain           []string // ssh options of a login without tunnels; nil for any other session
	rest            []string // the remote command, passed to ssh unchanged
}

func parseSSH(args []string, stderr io.Writer) (sshArgs, error) {
	var a sshArgs
	fs := flag.NewFlagSet("ssh", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(stderr, sshUsage+notesOf("ssh")); WriteFlags(stderr, fs) }
	fs.SetOutput(stderr)
	fs.IntVar(&a.port, "port", 0, "port of sshd in the VM (default: found from the VM's policy)")
	fs.StringVar(&a.user, "user", "", "login name in the VM")
	fs.StringVar(&a.key, "i", "", "private key file")
	fs.BoolVar(&a.check, "check", false, "check once for an SSH server without logging in. Omit VM to check all running VMs")
	fs.BoolVar(&a.stdio, "stdio", false, "join stdin and stdout to sshd in NAME (used by ssh itself)")
	fs.BoolVar(&a.config, "config", false, "print the SSH settings that make NAME.scuro work with ssh, scp and rsync")
	fs.BoolVar(&a.setup, "setup", false, "add Scuro host entries to ~/.ssh/config")
	fs.BoolVar(&a.remove, "remove", false, "with -setup, remove Scuro host entries from ~/.ssh/config")
	fs.BoolVar(&a.pinned, "pinned", false, "exit 0 if NAME keeps its host key between boots (used by the SSH config)")
	fs.BoolVar(&a.forget, "forget", false, "remove the saved host key of NAME (after you built the VM again)")
	fs.BoolVar(&a.noPin, "no-pin", false, "do not check or save host keys (accept any key)")
	fs.BoolVar(&a.noWait, "no-wait", false, "skip the readiness check and try SSH immediately, even if the VM is still starting")
	fs.StringVar(&a.instance, "instance", "", "connect only to the VM instance with this ID")
	if err := fs.Parse(args); err != nil {
		return a, err
	}
	modes := 0
	for _, m := range []bool{a.check, a.stdio, a.config, a.setup, a.forget, a.pinned} {
		if m {
			modes++
		}
	}
	bad := a.port < 0 || a.port > 65535 || modes > 1 || (a.remove && !a.setup) ||
		(flagGiven(fs, "instance") && (!validInstance(a.instance) || a.config || a.setup || a.forget || a.pinned))
	switch {
	case a.remove:
		bad = bad || fs.NArg() != 0 || a.port != 0 || a.user != "" || a.key != "" || a.noPin
	case a.config || a.setup:
		bad = bad || fs.NArg() != 0 || a.port != 0
	case a.check:
		// -instance names one boot of one VM.
		bad = bad || fs.NArg() > 1 || a.user != "" || a.key != "" || a.noPin || (a.instance != "" && fs.NArg() != 1)
	case a.stdio:
		bad = bad || fs.NArg() != 1 || a.user != "" || a.key != "" || a.noPin
	case a.forget || a.pinned:
		bad = bad || fs.NArg() != 1 || a.port != 0 || a.user != "" || a.key != "" || a.noPin
	default:
		bad = bad || fs.NArg() < 1
	}
	if bad {
		fmt.Fprint(stderr, sshUsage)
		return a, flag.ErrHelp
	}
	if fs.NArg() > 0 {
		a.name = vmName(fs.Arg(0))
		// -stdio, -forget and -pinned take the hostname that ssh and its
		// known hosts use; a session or a check takes a label too.
		if !a.stdio && !a.forget && !a.pinned {
			name, err := resolveName(fs.Arg(0))
			if err != nil {
				return a, err
			}
			a.name = name
		}
		if !helperipc.ValidImageName(a.name) {
			return a, fmt.Errorf("%q is not a valid VM name", fs.Arg(0))
		}
		a.rest = fs.Args()[1:]
	}
	return a, nil
}

// vmName drops the .scuro suffix, so NAME and NAME.scuro mean the same VM.
func vmName(s string) string { return strings.TrimSuffix(s, vmDomain) }

// pickSSHPort chooses the port when none was given: 22, then 2222, then the
// only port the host may reach.
func pickSSHPort(host []int) (int, error) {
	if port, _ := app.LoginPort(host); port != 0 {
		return port, nil
	}
	if len(host) == 0 {
		return 0, errors.New(`the VM's policy lets the host reach no port. SSH needs a guest SSH server and a network.listen rule with "from": ["host"]`)
	}
	return 0, fmt.Errorf("the host may reach ports %v. Choose one with -port", host)
}

// shellQuote makes s one word for the shell that runs a ProxyCommand. ssh
// expands %-tokens before the shell sees the line, so a literal % is doubled.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(strings.ReplaceAll(s, "'", `'\''`), "%", "%%") + "'"
}

// sshOpts are the options every connection to a VM carries. The connection
// runs over vsock through the daemon, which has already identified the VM, so
// nothing on a network can spoof it. A host key that lasts between boots is
// pinned on first use in the file known (see knownHostsPath); with known empty
// it is not pinned, which is right for a guest that makes a new key at every boot.
func sshOpts(proxy, known string) []string {
	o := []string{"-o", "ProxyCommand=" + proxy}
	if known == "" {
		o = append(o, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null")
	} else {
		o = append(o, "-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile="+known)
	}
	return append(o, "-o", "LogLevel=ERROR")
}

// knownHostsPath is the file that holds the pinned host keys of VMs.
func knownHostsPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "scuro", "known_hosts"), nil
}

// knownHostsConfig is the same file as written in an ssh config.
const knownHostsConfig = "~/.config/scuro/known_hosts"

// sshArgv builds the ssh command line. With an instance, the stream that
// ssh opens through its ProxyCommand reaches only that boot of the VM.
func sshArgv(self string, a sshArgs, port int, known string) []string {
	proxy := fmt.Sprintf("%s forward -stdio %s %d", shellQuote(self), a.name, port)
	if a.instance != "" {
		proxy = fmt.Sprintf("%s forward -stdio -instance %s %s %d", shellQuote(self), a.instance, a.name, port)
	}
	if a.plain != nil {
		proxy = loginProxy(self, a.name, a.instance, port)
	}
	argv := append([]string{"ssh"}, sshOpts(proxy, known)...)
	argv = append(argv, a.plain...)
	if a.user != "" {
		argv = append(argv, "-l", a.user)
	}
	if a.key != "" {
		argv = append(argv, "-i", a.key, "-o", "IdentitiesOnly=yes")
	}
	// The host is NAME.scuro, so that a Host entry for it in ~/.ssh/config applies.
	argv = append(argv, a.name+vmDomain)
	return append(argv, a.rest...)
}

// loginProxy is the ProxyCommand of a login without tunnels to one boot of a VM.
func loginProxy(self, name, instance string, port int) string {
	return fmt.Sprintf("%s forward -stdio -login -instance %s %s %d", shellQuote(self), instance, name, port)
}

// loginOpts keep a connection to itself: no other ssh of the user joins it
// later and opens a tunnel through it.
var loginOpts = []string{"-o", "ControlMaster=no", "-o", "ControlPath=none"}

// noTunnelOpts switch off every way in which ssh carries other traffic.
var noTunnelOpts = []string{"-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "Tunnel=no"}

// sshLogin returns the options with which the session a is a login and nothing
// more: no tunnel, and no forwarded agent or display. Such a login goes on while
// the network of the VM is blocked. more says that the settings of the user ask
// for one of these, or that this ssh always has a command line in a session, where
// ~C opens tunnels. Without a block they win: the session is then a forward like
// any other, and a block ends it. The options are nil when a cannot be a login.
func sshLogin(ssh string, a sshArgs, port int) (opts []string, more bool) {
	if a.instance == "" || !slices.Contains(policy.LoginPorts, port) {
		return nil, true
	}
	for _, arg := range a.rest {
		if !strings.HasPrefix(arg, "-") || arg == "--" {
			break // the command starts here
		}
		if strings.Trim(arg[1:], "tTqvnCxa46") != "" {
			return nil, true // an option of ssh that can open a tunnel, or takes a value
		}
	}
	args := append([]string{"-G"}, loginOpts...)
	if a.user != "" {
		args = append(args, "-l", a.user)
	}
	settings, err := sshSettings(ssh, append(args, a.name+vmDomain))
	commandLine, known := sshSetting(settings, "enableescapecommandline")
	noCommandLine := "EnableEscapeCommandline=no"
	if err != nil || !known {
		// An ssh before 9.2 does not know this option. It has no command line
		// without an escape character.
		noCommandLine = "EscapeChar=none"
	}
	return slices.Concat(loginOpts, noTunnelOpts, []string{"-o", noCommandLine}), err != nil || commandLine != "no" || !onlyLogin(settings)
}

// sshSettings prints the settings that ssh takes from the files of the user.
// Tests replace it.
var sshSettings = func(ssh string, args []string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, ssh, args...).Output()
	return string(out), err
}

// sshSetting returns a setting from the output of ssh -G.
func sshSetting(settings, name string) (value string, ok bool) {
	for line := range strings.Lines(settings) {
		if key, value, _ := strings.Cut(strings.TrimSpace(line), " "); strings.EqualFold(key, name) {
			return value, true
		}
	}
	return "", false
}

// onlyLogin reports whether the output of ssh -G asks for no tunnel, and for no
// forwarded agent or display.
func onlyLogin(settings string) bool {
	for _, name := range []string{"localforward", "remoteforward", "dynamicforward"} {
		if _, set := sshSetting(settings, name); set {
			return false
		}
	}
	for _, name := range []string{"forwardagent", "forwardx11", "tunnel"} {
		if value, _ := sshSetting(settings, name); value != "no" && value != "false" {
			return false
		}
	}
	return true
}

var osExecutable = os.Executable

var execSSH = func(path string, argv []string) error { return syscall.Exec(path, argv, os.Environ()) }

// findSSH finds the ssh client. Tests replace it.
var findSSH = func() (string, error) { return exec.LookPath("ssh") }

// listVMs asks the daemon for the running VMs, printing the error if it fails.
func listVMs(stderr io.Writer) ([]helperipc.VMInfo, bool) {
	resp, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpList})
	if err != nil {
		app.DaemonUnreachable(stderr, err)
		return nil, false
	}
	if resp.Error != "" {
		term.UIErr(stderr, resp.Error)
		return nil, false
	}
	return resp.VMs, true
}

// sshPortOf is the port of sshd in v: the one asked for, else found from its policy.
func sshPortOf(v helperipc.VMInfo, explicit int) (int, error) {
	if explicit != 0 {
		return explicit, nil
	}
	if app.PortsHidden(v) {
		return 0, fmt.Errorf("%s belongs to %s, and only its owner or root may do that", term.Clean(v.Name), app.Dash(term.Clean(v.Owner)))
	}
	return pickSSHPort(v.HostPorts)
}

// sshPort finds the port for NAME, printing the error if it cannot. It also
// says whether the VM keeps its host key between boots (a disk guest does; a
// Scuro-built guest makes a new key at every boot).
func sshPort(name string, explicit int, stderr io.Writer) (port int, stable, ok bool) {
	v, ok := sshVM(name, stderr)
	if !ok {
		return 0, false, false
	}
	p, err := sshPortOf(v, explicit)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 0, false, false
	}
	return p, v.Console, true
}

// notRunningHint names the next step for a VM that does not run. The log of a
// saved VM says why it stopped.
func notRunningHint(name string) string {
	if resp, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpList, All: true}); err == nil {
		for _, v := range resp.VMs {
			if v.Name == name {
				return "To see why, run scuro logs " + name + ". To start it, run scuro start " + name
			}
		}
	}
	return "List running VMs: scuro ps"
}

// sshVM finds the running VM NAME, printing the error if it is not running.
func sshVM(name string, stderr io.Writer) (helperipc.VMInfo, bool) {
	vms, ok := listVMs(stderr)
	if !ok {
		return helperipc.VMInfo{}, false
	}
	for _, v := range vms {
		if v.Name == name && app.State(v) != helperipc.StateStopped {
			return v, true
		}
	}
	term.UIErr(stderr, name+" is not running", notRunningHint(name))
	return helperipc.VMInfo{}, false
}

// vmLogin uses the authenticated image metadata and owner of this boot.
func vmLogin(v helperipc.VMInfo) string {
	resp, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpSSHLogin, Name: v.Name, ExpectedInstance: v.Instance})
	if err != nil || resp.Error != "" || len(resp.VMs) != 1 || resp.VMs[0].OwnerUID == nil {
		return ""
	}
	owner, err := user.LookupId(strconv.Itoa(*resp.VMs[0].OwnerUID))
	if err != nil {
		return ""
	}
	return owner.Username
}

// sshPinned exits 0 when NAME is a running VM whose host key lasts between
// boots, so that it can be pinned.
func sshPinned(name string) int {
	vms, ok := listVMs(io.Discard)
	if !ok {
		return 1
	}
	for _, v := range vms {
		if v.Name == name && app.State(v) != helperipc.StateStopped && v.Console {
			return 0
		}
	}
	return 1
}

func sshCmd(args []string, stdout, stderr io.Writer) int {
	a, err := parseSSH(args, stderr)
	if err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			msg, hint := errHint(err)
			term.UIErr(stderr, msg, hint)
		}
		return 2
	}
	self, err := osExecutable()
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	switch {
	case a.config:
		user, key, err := sshLoginDefaults(a.user, a.key)
		if err != nil {
			term.UIErr(stderr, term.ErrText(err))
			return 2
		}
		fmt.Fprint(stdout, sshConfigBlockFor(self, !a.noPin, user, key))
		return 0
	case a.setup && a.remove:
		return sshSetupRemove(stdout, stderr)
	case a.setup:
		user, key, err := sshLoginDefaults(a.user, a.key)
		if err != nil {
			term.UIErr(stderr, term.ErrText(err))
			return 2
		}
		return sshSetup(self, !a.noPin, user, key, stdout, stderr)
	case a.forget:
		return sshForget(a.name, stdout, stderr)
	case a.pinned:
		return sshPinned(a.name)
	case a.check:
		return sshCheck(a, stdout, stderr)
	case a.stdio:
		port, _, ok := sshPort(a.name, a.port, stderr)
		if !ok {
			return 1
		}
		return forwardStdio(a.name, a.instance, strconv.Itoa(port), false, stderr)
	}
	v, ok := sshVM(a.name, stderr)
	if !ok {
		return 1
	}
	if a.instance != "" && v.Instance != a.instance {
		term.UIErr(stderr, replacedText(v.Name), "Select the VM again")
		return 1
	}
	rc, _ := sshSession(self, a, v, stderr)
	return rc
}

// sshSession waits for SSH in the running VM v and logs in, or runs the
// command a.rest. Every probe, the login lookup and the session itself go
// to the boot v names: a restart in between cancels the connection. ran
// reports whether ssh started; rc is then its exit status.
func sshSession(self string, a sshArgs, v helperipc.VMInfo, stderr io.Writer) (rc int, ran bool) {
	a.instance = v.Instance
	port, err := sshPortOf(v, a.port)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1, false
	}
	if !a.noWait && !sshWait(v.Name, v.Instance, port, sshWaitLimit, stderr, "Press Ctrl-C to cancel this connection attempt. The VM keeps running.") {
		return 1, false
	}
	stable := v.Console
	if a.user == "" {
		// The command line wins over ~/.ssh/config, so a User line there
		// meant for other VMs cannot turn this login away.
		a.user = vmLogin(v)
	}
	ssh, err := findSSH()
	if err != nil {
		term.UIErr(stderr, "ssh is not installed", "Install the OpenSSH client package")
		return 1, false
	}
	known := ""
	if !a.noPin && stable {
		if known, err = knownHostsPath(); err == nil {
			err = os.MkdirAll(filepath.Dir(known), 0o700)
		}
		if err != nil {
			term.UIErr(stderr, term.ErrText(err))
			return 1, false
		}
	}
	blocked := slices.Contains(v.NetworkBlocks, helperipc.NetworkBlockVM)
	opts, more := sshLogin(ssh, a, port)
	if !more || blocked {
		a.plain = opts
	}
	if more && blocked && opts != nil {
		uiProgress(stderr, "The network of %s is blocked. SSH opens no tunnels and does not forward your keys", v.Name)
	}
	argv := sshArgv(self, a, port, known)
	if len(a.rest) == 0 && os.Getenv(embeddedTerminal) == "" && (a.child || term.IsTTY(stderr) && term.IsTTY(os.Stdin)) {
		// An interactive login looks like the host's own shell when the
		// account name matches, so say where the session starts and ends.
		host, _ := os.Hostname()
		if a.user != "" {
			uiProgress(stderr, "Logging in to VM %s as %s. Type exit to return to %s", v.Name, a.user, host)
		} else {
			uiProgress(stderr, "Logging in to VM %s. Type exit to return to %s", v.Name, host)
		}
		rc := runSSH(ssh, argv)
		uiProgress(stderr, "SSH ended for VM %s. This terminal is on %s", v.Name, host)
		return rc, true
	}
	if err := execSSH(ssh, argv); err != nil {
		term.UIErr(stderr, "cannot start ssh: "+err.Error())
	}
	return 1, false
}

// runSSH runs ssh as a child and returns its exit status. Ctrl-C and Ctrl-\
// go to the foreground process group. Catch them here so the child
// starts with the normal signal dispositions and can handle them.
var runSSH = func(path string, argv []string) int {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGQUIT)
	defer signal.Stop(signals)
	cmd := exec.Command(path, argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
				return 128 + int(status.Signal())
			}
			return exit.ExitCode()
		}
		term.UIErr(os.Stderr, "cannot start ssh: "+err.Error())
		return 1
	}
	return 0
}

// sshWaitLimit is how long `scuro ssh NAME` waits for a starting VM. A
// Debian machine's first start installs its system, which can take minutes.
const sshWaitLimit = 15 * time.Minute

// sshWait is waitForSSH; tests replace it.
var sshWait = waitForSSH

// waitForSSH waits until sshd answers in a running VM, showing the VM's latest
// console line meanwhile. It gives up when the VM stops or the limit passes.
// With an instance, it waits only for that boot.
func waitForSSH(name, instance string, port int, limit time.Duration, stderr io.Writer, cancelHint string) bool {
	_, err := sshBanner(name, instance, port)
	if err == nil {
		return true
	}
	if !sshIsStarting(err) {
		sshWaitFailed(name, err, stderr)
		return false
	}
	uiProgress(stderr, "Waiting up to %s for SSH on %s (port %d)", limit.Round(time.Second), name, port)
	uiProgress(stderr, "%s", cancelHint)
	deadline := time.Now().Add(limit)
	delay := 200 * time.Millisecond
	last := ""
	for time.Now().Before(deadline) {
		time.Sleep(min(delay, time.Until(deadline)))
		delay = min(delay*2, 3*time.Second)
		if _, err = sshBanner(name, instance, port); err == nil {
			return true
		} else if !sshIsStarting(err) {
			sshWaitFailed(name, err, stderr)
			return false
		}
		resp, cerr := daemon.Call(app.DaemonSocket, helperipc.Request{Op: helperipc.OpList, SkipHealth: true})
		if cerr != nil {
			app.DaemonUnreachable(stderr, cerr)
			return false
		}
		if resp.Error != "" {
			term.UIErr(stderr, "Cannot read VM inventory: "+resp.Error)
			return false
		}
		running, replaced := false, false
		for _, v := range resp.VMs {
			if v.Name == name && app.State(v) == helperipc.StateRunning {
				running, replaced = true, instance != "" && v.Instance != instance
			}
		}
		if replaced {
			term.UIErr(stderr, replacedText(name), "Select the VM again")
			return false
		}
		if !running {
			term.UIErr(stderr, name+" is no longer running. SSH was unavailable", "Check the VM console with scuro logs "+name)
			return false
		}
		if logs, lerr := daemon.Call(app.DaemonSocket, helperipc.Request{Op: helperipc.OpLogs, Name: name, Lines: 1}); lerr == nil && logs.Error == "" {
			if line := plainText(strings.TrimSpace(logs.Log), 100); line != "" && line != last {
				last = line
				uiProgress(stderr, "    %s", line)
			}
		}
	}
	term.UIErr(stderr, name+" did not respond to SSH within "+limit.String(), "Check the VM console with scuro logs "+name)
	return false
}

// sshWaitFailed reports why the wait for SSH ended early.
func sshWaitFailed(name string, err error, stderr io.Writer) {
	if instanceChanged(err) {
		term.UIErr(stderr, replacedText(name), "Select the VM again")
		return
	}
	term.UIErr(stderr, name+": "+err.Error())
}

// The router can open a stream before the guest connects to its local SSH
// port. A close or timeout before the banner can mean sshd is still starting.
type sshBannerPending string

func (e sshBannerPending) Error() string { return string(e) }

func sshIsStarting(err error) bool {
	var pending sshBannerPending
	return errors.As(err, &pending) || (err != nil && strings.Contains(err.Error(), proto.CodeConnectFailed))
}

// sshBanner opens the port and reads the first line sshd sends. The banner is
// written by the guest, so it is cut short and stripped of anything that is
// not plain text before it is shown.
func sshBanner(name, instance string, port int) (string, error) {
	c, err := dialForwardTo(app.DaemonSocket, name, instance, port, instance != "" && slices.Contains(policy.LoginPorts, port))
	if err != nil {
		return "", err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReaderSize(c, 512).ReadSlice('\n')
	if err != nil && len(line) == 0 {
		switch {
		case errors.Is(err, os.ErrDeadlineExceeded):
			return "", sshBannerPending(fmt.Sprintf("port %d did not send an SSH banner within 5 seconds", port))
		case errors.Is(err, io.EOF), errors.Is(err, syscall.ECONNRESET):
			return "", sshBannerPending(fmt.Sprintf("port %d closed before sending an SSH banner", port))
		default:
			return "", fmt.Errorf("read SSH banner on port %d: %w", port, err)
		}
	}
	banner := plainText(string(line), 60)
	if !strings.HasPrefix(banner, "SSH-") {
		return "", fmt.Errorf("port %d is open but does not speak ssh", port)
	}
	return banner, nil
}

func plainText(s string, limit int) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < limit; i++ {
		if s[i] >= 0x20 && s[i] < 0x7f {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// login is the command that logs in to what a check looked at: the same boot
// and port when they were given, and the VM by its hostname, not a label.
func (a sshArgs) login(name string) string {
	cmd := "scuro ssh "
	if a.port != 0 {
		cmd += fmt.Sprintf("-port %d ", a.port)
	}
	if a.instance != "" {
		cmd += "-instance " + a.instance + " "
	}
	return cmd + "@" + name
}

// sshCheck says whether ssh answers in one VM, or in each running VM.
func sshCheck(a sshArgs, stdout, stderr io.Writer) int {
	vms, ok := listVMs(stderr)
	if !ok {
		return 1
	}
	var targets []helperipc.VMInfo
	for _, v := range vms {
		if app.State(v) == helperipc.StateStopped || (a.name != "" && v.Name != a.name) {
			continue
		}
		targets = append(targets, v)
	}
	if a.name != "" && len(targets) == 0 {
		term.UIErr(stderr, a.name+" is not running", notRunningHint(a.name))
		return 1
	}
	if len(targets) == 0 {
		term.UINote(stderr, "No VMs are running")
		return 0
	}
	rc := 0
	for _, v := range targets {
		port, err := sshPortOf(v, a.port)
		if err == nil {
			// The boot named with -instance, else the one the list shows.
			// The daemon refuses a probe of a boot that is gone.
			inst := v.Instance
			if a.instance != "" {
				inst = a.instance
			}
			var banner string
			if banner, err = sshBanner(v.Name, inst, port); err == nil {
				term.UIOK(stdout, "SSH responded on %s port %d. Server banner: %s", v.Name, port, banner)
				continue
			}
		}
		switch {
		case instanceChanged(err):
			term.UIErr(stderr, replacedText(v.Name), "Select the VM again")
		case sshIsStarting(err):
			if strings.Contains(err.Error(), proto.CodeConnectFailed) {
				err = fmt.Errorf("cannot reach the guest SSH service on port %d", port)
			}
			term.UIWarn(stderr, "SSH on %s is not ready: %v", v.Name, err)
			if a.name != "" {
				term.UINote(stderr, "The VM can still be starting. To wait for SSH and log in, use %s", a.login(v.Name))
			}
		case a.name != "":
			term.UIErr(stderr, v.Name+": "+err.Error())
		default:
			// Without a name, a VM that offers no ssh is not a failure.
			term.UINote(stdout, "SSH unavailable on %s: %v", v.Name, err)
			continue
		}
		rc = 1
	}
	return rc
}

// sshConfigBlockFor is the block with a login name and key that every VM
// takes unless a Host entry of your own above it says otherwise.
func sshConfigBlockFor(self string, pin bool, user, key string) string {
	b := app.SSHBlockBegin + "\n"
	if pin {
		// ssh takes the quotes and backslashes of its own first, then a shell
		// reads the rest.
		check := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(shellQuote(self) + " ssh -pinned %h")
		b += "Match host *" + vmDomain + " exec \"" + check + "\"\n" +
			"    StrictHostKeyChecking accept-new\n" +
			"    UserKnownHostsFile " + knownHostsConfig + "\n"
	}
	b += "Host *" + vmDomain + "\n"
	if user != "" {
		b += "    User " + user + "\n"
	}
	if key != "" {
		b += "    IdentityFile " + key + "\n" + "    IdentitiesOnly yes\n"
	}
	return b +
		"    ProxyCommand " + shellQuote(self) + " ssh -stdio %h\n" +
		"    StrictHostKeyChecking no\n" +
		"    UserKnownHostsFile /dev/null\n" +
		"    LogLevel ERROR\n" +
		app.SSHBlockEnd + "\n"
}

// mergeSSHConfig puts block at the top of an ssh config, replacing an earlier
// block of ours wherever it was. ssh uses the first value it finds for each
// option, so the block has to come first or an earlier "Host *" would win.
// Settings that sat above the first Host or Match line apply to every host; they
// are kept after a "Host *" line that ends our block. Everything else is left
// as it was.
func mergeSSHConfig(existing, block string) (string, error) {
	if i := strings.Index(existing, app.SSHBlockBegin); i >= 0 {
		j := strings.Index(existing[i:], app.SSHBlockEnd)
		if j < 0 {
			return "", errors.New("the scuro section in ~/.ssh/config has no end line. Correct or remove it in a text editor")
		}
		end := i + j + len(app.SSHBlockEnd)
		existing = strings.TrimRight(existing[:i], "\n") + "\n" + strings.TrimLeft(existing[end:], "\n")
	}
	rest := strings.TrimLeft(existing, "\n")
	if rest == "" {
		return block, nil
	}
	if !strings.HasSuffix(rest, "\n") {
		rest += "\n"
	}
	if hasGlobalSettings(rest) {
		block = strings.Replace(block, app.SSHBlockEnd, "Host *\n"+app.SSHBlockEnd, 1)
	}
	return block + "\n" + rest, nil
}

// hasGlobalSettings says whether a config has settings before its first Host or
// Match line.
func hasGlobalSettings(cfg string) bool {
	for _, line := range strings.Split(cfg, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || t[0] == '#' {
			continue
		}
		kw := strings.ToLower(t)
		if k := strings.IndexAny(kw, " \t="); k >= 0 {
			kw = kw[:k]
		}
		return kw != "host" && kw != "match"
	}
	return false
}

// sshForget drops the pinned host key of NAME, for a VM that was rebuilt.
func sshForget(name string, stdout, stderr io.Writer) int {
	known, err := knownHostsPath()
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	if _, err := os.Stat(known); err != nil {
		term.UINote(stdout, "No host key is saved for %s", name)
		return 0
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		term.UIErr(stderr, "ssh-keygen is not installed", "Install the OpenSSH client package")
		return 1
	}
	if out, err := exec.Command(keygen, "-R", name+vmDomain, "-f", known).CombinedOutput(); err != nil {
		term.UIErr(stderr, "Cannot remove the saved key: "+plainText(string(out), 200))
		return 1
	}
	os.Remove(known + ".old")
	term.UIOK(stdout, "Removed the saved host key of %s. The next connection saves the new key", name)
	return 0
}

// forgetPinnedKey drops the host key that scuro ssh pinned for NAME, if there is one,
// and says whether it did. A VM made again under the same name gets a new key.
func forgetPinnedKey(name string) bool {
	known, err := knownHostsPath()
	if err != nil {
		return false
	}
	if _, err := os.Stat(known); err != nil {
		return false
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		return false
	}
	host := name + vmDomain
	if exec.Command(keygen, "-F", host, "-f", known).Run() != nil {
		return false
	}
	if exec.Command(keygen, "-R", host, "-f", known).Run() != nil {
		return false
	}
	os.Remove(known + ".old")
	return true
}

// sshConfigPath is ~/.ssh/config, with a symbolic link followed.
func sshConfigPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	path := filepath.Join(home, ".ssh", "config")
	if p, err := filepath.EvalSymlinks(path); err == nil {
		path = p
	}
	return path, nil
}

// writeSSHConfig replaces the SSH config at path with text, keeping its
// permissions. It writes beside the file and renames, so a failure never
// leaves half a config.
func writeSSHConfig(path, text string) error {
	mode := os.FileMode(0o600)
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".config-scuro-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, werr := tmp.WriteString(text)
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Chmod(tmp.Name(), mode)
	}
	if werr == nil {
		werr = os.Rename(tmp.Name(), path)
	}
	return werr
}

// unmergeSSHConfig takes the scuro block out of an ssh config. found is false
// when there was none.
func unmergeSSHConfig(existing string) (text string, found bool, err error) {
	i := strings.Index(existing, app.SSHBlockBegin)
	if i < 0 {
		return existing, false, nil
	}
	j := strings.Index(existing[i:], app.SSHBlockEnd)
	if j < 0 {
		return "", false, errors.New("the scuro section in ~/.ssh/config has no end line. Correct or remove it in a text editor")
	}
	head := strings.TrimRight(existing[:i], "\n")
	tail := strings.TrimLeft(existing[i+j+len(app.SSHBlockEnd):], "\n")
	switch {
	case head == "":
		return tail, true, nil
	case tail == "":
		return head + "\n", true, nil
	}
	return head + "\n\n" + tail, true, nil
}

// sshSetupRemove takes what scuro ssh -setup added out of ~/.ssh/config.
func sshSetupRemove(stdout, stderr io.Writer) int {
	path, err := sshConfigPath()
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	text, found, err := unmergeSSHConfig(string(old))
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	if !found {
		term.UIOK(stdout, "~/.ssh/config has no scuro settings")
		return 0
	}
	if err := writeSSHConfig(path, text); err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	term.UIOK(stdout, "removed the scuro settings from ~/.ssh/config")
	return 0
}

func sshSetup(self string, pin bool, user, key string, stdout, stderr io.Writer) int {
	path, err := sshConfigPath()
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	if pin {
		if known, err := knownHostsPath(); err == nil {
			if err := os.MkdirAll(filepath.Dir(known), 0o700); err != nil {
				term.UIErr(stderr, term.ErrText(err))
				return 1
			}
		}
	}
	text, err := mergeSSHConfig(string(old), sshConfigBlockFor(self, pin, user, key))
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	if text == string(old) {
		term.UIOK(stdout, "~/.ssh/config already has the scuro settings")
		return 0
	}
	if err := writeSSHConfig(path, text); err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	term.UIOK(stdout, "added the scuro settings to ~/.ssh/config")
	term.UINote(stdout, "ssh, scp, sftp and rsync reach VMs as NAME%s", vmDomain)
	term.UINote(stdout, "The settings point to %s. Run scuro ssh -setup again if that file moves", self)
	return 0
}

// sshLoginDefaults checks the login name and key file given to -setup or
// -config, and writes the key as a full path (~ is the home directory), since
// ssh reads the config from anywhere.
func sshLoginDefaults(user, key string) (string, string, error) {
	if user != "" {
		ok := len(user) <= 32
		for i, r := range user {
			if !(r >= 'a' && r <= 'z' || r == '_' || i > 0 && (r >= '0' && r <= '9' || r == '-' || r == '.')) {
				ok = false
			}
		}
		if !ok {
			return "", "", fmt.Errorf("%q is not a login name (lowercase letters, digits, - _ .)", user)
		}
	}
	if key != "" {
		if key == "~" || strings.HasPrefix(key, "~/") {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", "", err
			}
			key = filepath.Join(home, strings.TrimPrefix(key, "~"))
		}
		abs, err := filepath.Abs(key)
		if err != nil {
			return "", "", err
		}
		key = abs
		if strings.ContainsAny(key, " \t\r\n\"'#%$\\") {
			return "", "", fmt.Errorf("the key path %q has characters ssh config cannot take safely. Move the key", key)
		}
		if st, err := os.Stat(key); err != nil || !st.Mode().IsRegular() {
			return "", "", fmt.Errorf("the key file %s does not exist", key)
		}
	}
	return user, key, nil
}
