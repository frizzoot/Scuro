package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

var cpUsage = usageOf("cp")

type cpArgs struct {
	recursive bool
	verbose   bool
	transport string
	port      int
	key       string
	instance  string // the boot to copy to or from; "" for the one running now
	json      bool
	// The program that started this copy cancels it by closing its standard input.
	stdinCancel bool
	maxMiB      int // for a copy out of a VM: how much may come. 0 is no limit
	paths       []string
}

// quiet reports whether a program runs this copy, so nothing may be asked.
func (a cpArgs) quiet() bool { return a.json || a.stdinCancel }

// vmPath is a path written NAME:PATH or USER@NAME:PATH. A path with a slash
// before its first colon (./a:b) is a local one, as in scp.
func vmPath(s string) (name string, ok bool) {
	i := strings.IndexByte(s, ':')
	if i <= 0 || strings.Contains(s[:i], "/") {
		return "", false
	}
	user, host := splitVMAddress(s[:i])
	if user != "" && strings.Trim(strings.TrimSuffix(user, "@"), "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") != "" {
		return "", false
	}
	if user == "@" {
		return "", false
	}
	host = vmName(host)
	return host, helperipc.ValidImageName(host)
}

func splitVMAddress(address string) (user, vm string) {
	at := strings.LastIndexByte(address, '@') + 1
	return address[:at], address[at:]
}

func parseCp(args []string, stderr io.Writer) (cpArgs, string, error) {
	var a cpArgs
	fs := flag.NewFlagSet("cp", flag.ContinueOnError)
	fs.Usage = flagUsage(fs, stderr)
	fs.SetOutput(stderr)
	fs.BoolVar(&a.recursive, "r", false, "copy directories")
	fs.BoolVar(&a.verbose, "v", false, "show the selected transport")
	fs.StringVar(&a.transport, "transport", "auto", "file copy `TRANSPORT`: agent, auto or ssh")
	fs.IntVar(&a.port, "port", 0, "port of sshd in the VM (default: found from the VM's policy)")
	fs.StringVar(&a.key, "i", "", "private key file")
	fs.StringVar(&a.instance, "instance", "", "copy only to or from the VM instance with this ID")
	fs.BoolVar(&a.json, "json", false, "print the result as JSON and ask no questions")
	fs.BoolVar(&a.stdinCancel, "stdin-cancel", false, "cancel the copy when standard input closes. Ask no questions")
	fs.IntVar(&a.maxMiB, "max-mib", 0, "from a VM through its guest agent: stop before the files are larger than this together, in MiB")
	if err := fs.Parse(args); err != nil {
		return a, "", err
	}
	if flagGiven(fs, "max-mib") && (a.maxMiB < 1 || a.maxMiB > 1<<30) {
		return a, "", errors.New("-max-mib must be a number of MiB, 1 or more")
	}
	switch a.transport {
	case "auto", "ssh", "agent":
	default:
		return a, "", errors.New("transport must be agent, auto, or ssh")
	}
	a.paths = fs.Args()
	if len(a.paths) < 2 || a.port < 0 || a.port > 65535 || flagGiven(fs, "instance") && !validInstance(a.instance) {
		fmt.Fprint(stderr, cpUsage)
		return a, "", flag.ErrHelp
	}
	// Uploads: local sources, VM destination. Downloads: VM sources, local destination.
	last := len(a.paths) - 1
	dest, destVM := vmPath(a.paths[last])
	vm := ""
	for _, p := range a.paths[:last] {
		n, isVM := vmPath(p)
		switch {
		case destVM && isVM:
			return a, "", errors.New("both sides are VMs. Copy through this machine in two steps")
		case !destVM && !isVM:
			return a, "", errors.New("one side must be a VM, written NAME:PATH")
		case !destVM && vm != "" && vm != n:
			return a, "", errors.New("the sources are in different VMs. Copy from one VM at a time")
		}
		vm = n
	}
	if destVM {
		vm = dest
	}
	if a.maxMiB != 0 {
		// scp has no such limit, so this copy never changes to SSH.
		switch {
		case destVM:
			return a, "", errors.New("-max-mib is only for a copy out of a VM")
		case a.transport == "ssh":
			return a, "", errors.New("-max-mib needs a copy through the guest agent, not SSH")
		}
		a.transport = "agent"
	}
	needsSSH := a.port != 0 || a.key != ""
	for _, p := range a.paths {
		if _, ok := vmPath(p); ok {
			address, _, _ := strings.Cut(p, ":")
			user, _ := splitVMAddress(address)
			needsSSH = needsSSH || user != ""
		}
	}
	if needsSSH {
		if a.transport == "agent" {
			return a, "", errors.New("SSH usernames, ports, and keys require the SSH copy transport")
		}
		a.transport = "ssh"
	}
	return a, vm, nil
}

// cpArgv builds the scp command line. The proxy asks for the VM's name again
// through %h, so the port is found when the connection is made. With login, the
// ProxyCommand of a login, scp opens no tunnel and shares no connection.
func cpArgv(self string, a cpArgs, known, login string) []string {
	proxy := shellQuote(self) + " ssh -stdio "
	if a.port != 0 {
		proxy += "-port " + strconv.Itoa(a.port) + " "
	}
	if a.instance != "" {
		proxy += "-instance " + a.instance + " "
	}
	// -s: always the SFTP protocol. The old one, which scp still takes from
	// options of the user or an old release, lets the VM choose the names of
	// the files it sends and expands the path in the VM's shell. An scp
	// without -s refuses the option and copies nothing.
	argv := []string{"scp", "-s"}
	if login != "" {
		argv = append(append(argv, sshOpts(login, known)...), slices.Concat(loginOpts, noTunnelOpts)...)
	} else {
		argv = append(argv, sshOpts(proxy+"%h", known)...)
	}
	if a.quiet() {
		argv = append(argv, "-o", "BatchMode=yes")
	}
	if a.recursive {
		argv = append(argv, "-r")
	}
	if a.key != "" {
		argv = append(argv, "-i", a.key, "-o", "IdentitiesOnly=yes")
	}
	// Anything after "--" is a file name, even one that starts with a dash.
	argv = append(argv, "--")
	for _, p := range a.paths {
		argv = append(argv, qualifyVMPath(p))
	}
	return argv
}

// qualifyVMPath turns NAME:PATH into NAME.scuro:PATH, so the host settings a
// person keeps for NAME.scuro in ~/.ssh/config (User, IdentityFile) apply here too.
func qualifyVMPath(s string) string {
	name, ok := vmPath(s)
	address, path, colon := strings.Cut(s, ":")
	if !ok {
		// A local path with a colon needs a slash before it for scp.
		if colon && !strings.Contains(address, "/") {
			return "./" + s
		}
		return s
	}
	user, _ := splitVMAddress(address)
	return user + name + vmDomain + ":" + path
}

func cpCmd(args []string, stdout, stderr io.Writer) int {
	a, vm, err := parseCp(args, stderr)
	if err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			term.UIErr(stderr, term.ErrText(err), "Example: scuro cp notes.txt debian:/tmp/")
		}
		return 2
	}
	// A copy that ends early removes the file it was writing, so signals end
	// the copy and not the process.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	context.AfterFunc(ctx, stop) // a second Ctrl-C ends the process
	if a.stdinCancel {
		var cancel context.CancelFunc
		ctx, cancel = untilStdinCloses(ctx)
		defer cancel()
	}
	if a.transport != "ssh" {
		// Through the VM's agent when its policy allows (no sshd needed).
		if handled, rc := agentCopy(ctx, a, vm, stderr); handled {
			return copyResult(a, vm, "agent", rc, stdout, stderr)
		}
		if a.transport == "agent" {
			term.UIErr(stderr, "Agent file copy is unavailable or disabled by the VM policy")
			return 1
		}
	}
	v, ok := sshVM(vm, stderr)
	if !ok {
		return 1
	}
	if a.instance != "" && v.Instance != a.instance {
		term.UIErr(stderr, replacedText(vm), "Select the VM again")
		return 1
	}
	port, err := sshPortOf(v, a.port)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	known := ""
	if v.Console { // its host key lasts between boots
		var err error
		if known, err = knownHostsPath(); err == nil {
			err = os.MkdirAll(filepath.Dir(known), 0o700)
		}
		if err != nil {
			term.UIErr(stderr, term.ErrText(err))
			return 1
		}
	}
	self, err := osExecutable()
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	scp, err := exec.LookPath("scp")
	if err != nil {
		term.UIErr(stderr, "scp is not installed", "Install the OpenSSH client package")
		return 1
	}
	login := ""
	if v.Instance != "" && slices.Contains(policy.LoginPorts, port) {
		login = loginProxy(self, v.Name, v.Instance, port)
	}
	argv := cpArgv(self, a, known, login)
	if a.quiet() {
		return copyResult(a, vm, "ssh", quietSCP(ctx, scp, argv, a, vm, stderr), stdout, stderr)
	}
	if a.verbose {
		term.UINote(stderr, "Copy transport: ssh")
	}
	stop()
	if err := execSSH(scp, argv); err != nil {
		term.UIErr(stderr, "cannot start scp: "+err.Error())
	}
	return 1
}

// cancelStdin is where -stdin-cancel waits for the end. Tests replace it.
var cancelStdin io.Reader = os.Stdin

// untilStdinCloses is -stdin-cancel: a context that ends when standard input
// closes, so a command ends with the program that started it.
func untilStdinCloses(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		io.Copy(io.Discard, cancelStdin)
		cancel()
	}()
	return ctx, cancel
}

// copyResult reports a copy that ended and returns its exit status.
func copyResult(a cpArgs, vm, transport string, rc int, stdout, stderr io.Writer) int {
	if a.verbose {
		term.UINote(stderr, "Copy transport: %s", transport)
	}
	if rc != 0 || !a.json {
		return rc
	}
	return writeJSONObject(stdout, stderr, map[string]any{"action": "cp", "name": vm, "transport": transport})
}

// quietSCP runs scp for a program: scp asks nothing, and its own messages
// become one error.
func quietSCP(ctx context.Context, scp string, argv []string, a cpArgs, vm string, stderr io.Writer) int {
	note := &capped{max: 64 << 10}
	cmd := exec.CommandContext(ctx, scp, argv[1:]...)
	cmd.Stderr = note
	// scp ends its ssh, and ssh its connection.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = copyCancelLimit
	err := cmd.Run()
	if err == nil {
		return 0
	}
	if ctx.Err() != nil {
		term.UIErr(stderr, "The copy was cancelled. Files that were already copied stay, and the last one can be incomplete")
		return 1
	}
	way := "from"
	if _, upload := vmPath(a.paths[len(a.paths)-1]); upload {
		way = "to"
	}
	text, hint := scpReason(note.String(), vm)
	if text == "" {
		text = err.Error()
	}
	term.UIErr(stderr, copyFailed(way, vm, text).Error(), hint)
	return 1
}

// scpReason finds the reason in what scp, ssh and the proxy command printed.
func scpReason(out, vm string) (text, hint string) {
	switch {
	case strings.Contains(out, "Host key verification failed"):
		return "the SSH host key of the VM is not the one that Scuro remembers", "If you built the VM again, remove the old key: scuro ssh -forget " + vm
	case strings.Contains(out, "Permission denied ("):
		return "the SSH server in the VM accepted no key", "Unlock the key with ssh-add, or select one with -i"
	}
	for line := range strings.Lines(out) {
		line = strings.TrimSpace(line)
		for _, own := range []string{"Error: ", "scp: "} {
			line = strings.TrimPrefix(line, own)
		}
		if line != "" {
			return line, ""
		}
	}
	return "", ""
}
