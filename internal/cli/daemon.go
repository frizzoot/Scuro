package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
	"scuro/internal/router"
	"scuro/internal/term"
	"scuro/internal/vsock"
)

// lookupImage looks up one installed image from the daemon's image list.
func lookupImage(name string) (helperipc.ImageInfo, bool) {
	resp, err := daemon.Call(app.DaemonSocket, helperipc.Request{Op: helperipc.OpImages})
	if err != nil || resp.Error != "" {
		return helperipc.ImageInfo{}, false
	}
	for _, im := range resp.Images {
		if im.Name == name {
			return im, true
		}
	}
	return helperipc.ImageInfo{}, false
}

// imageNeedsLogin reports whether an installed image makes a login account
// from the starting user's SSH keys on its first start (the Debian machine).
// An image the daemon cannot describe is left to the start itself.
func imageNeedsLogin(name string) bool {
	im, ok := lookupImage(name)
	return ok && im.NeedsLogin
}

// imageBootOf reads how the installed image name boots: "disk" for an
// imported OS disk, "" for a Scuro image. known is false when the image list
// cannot be read or does not hold the image.
func imageBootOf(name string) (boot string, known bool) {
	im, ok := lookupImage(name)
	if !ok {
		return "", false
	}
	return im.Boot, true
}

func callDaemon(req helperipc.Request, verbose bool, stdout, stderr io.Writer) int {
	resp, err := app.DaemonCall(req)
	if err != nil {
		app.DaemonUnreachable(stderr, err)
		return 1
	}
	if resp.Error != "" {
		term.UIErr(stderr, resp.Error, opHint(req, resp.Error))
		return 1
	}
	for _, p := range resp.Problems {
		term.UIWarn(stdout, "%s", p)
	}
	io.WriteString(stdout, resp.Log)
	switch req.Op {
	case helperipc.OpStart:
		writeStarted(stdout, resp.VMs, "started")
	case helperipc.OpLogs:
		if resp.Log == "" {
			term.UIWarn(stderr, "the console log of %s is empty", req.Name)
		}
	default:
		writeVMs(stdout, resp.VMs, verbose, time.Now())
		reportUnread(resp, stderr)
		if req.Op == helperipc.OpList && len(resp.VMs) == 0 && len(resp.Unread) == 0 {
			if req.All {
				term.UINote(stderr, "No running or saved VMs")
			} else {
				term.UINote(stderr, "No VMs are running")
			}
		}
	}
	return 0
}

// reportDaemonDial prints the shared explanation when err is a failed
// connection to the daemon, and reports whether it did.
func reportDaemonDial(stderr io.Writer, err error) bool {
	var d *app.DaemonDialError
	if !errors.As(err, &d) {
		return false
	}
	app.DaemonUnreachable(stderr, d.Err)
	return true
}

// opHint suggests a next step for a request the daemon refused.
func opHint(req helperipc.Request, msg string) string {
	switch {
	case strings.Contains(msg, "is not installed"):
		return "List installed images: scuro image ls"
	case req.Op == helperipc.OpVaultUpgrade && strings.Contains(msg, "is not a saved VM"):
		return "Give the policy of its VM: scuro vault upgrade -policy FILE " + req.Name
	case strings.Contains(msg, "is not a saved VM"):
		return "List saved VMs: scuro ps -a"
	case strings.Contains(msg, "is not running"):
		return "List running VMs: scuro ps"
	case req.Op == helperipc.OpStart && strings.Contains(msg, "A vault of an earlier VM uses this name"):
		return "Add -reuse-vault to attach it. Use the original boot settings"
	case req.Op == helperipc.OpCreate && strings.Contains(msg, "of an earlier VM uses the hostname"):
		return "Choose another hostname. To attach that vault, add -start -reuse-vault"
	}
	return ""
}

func daemonCmd(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	fs.Usage = flagUsage(fs, stderr)
	fs.SetOutput(stderr)
	sock := fs.String("socket", daemon.DefaultSocket, "CLI socket")
	helperSock := fs.String("helper", helperipc.DefaultSocket, "helper socket")
	usersFile := fs.String("users-file", daemon.DefaultUsersFile, "root-owned file listing the uids allowed to use the CLI, one per line; read again when it changes (manage it with scuro user ls, add and rm)")
	insecure := fs.Bool("insecure-no-secure-channel", false, "INSECURE: run every VM without the authenticated, encrypted link to the router (see docs/channels.md)")
	stateDir := fs.String("state-dir", daemon.DefaultStateDir, "directory of the saved VMs, secrets, network blocks and VM pauses; required, because scuro start NAME and running VMs need it after a restart of the daemon")
	noOwners := fs.Bool("insecure-no-vm-owners", false, "INSECURE: let every allowed user stop, read the log of, forward to and change the rules of every VM, not just their own (see docs/running-vms.md)")
	noInspect := fs.Bool("no-inspect", false, "disable inspection for all VMs: issue no inspection CA and refuse read_only egress and destinations requiring credential swaps, even under full rules (see docs/policy.md)")
	requireSeal := fs.Bool("require-secret-seal", false, "refuse plaintext secret storage, but allow startup with a locked TPM-sealed store (see docs/secrets.md)")
	noSeal := fs.Bool("insecure-no-secret-seal", false, "INSECURE: keep secrets as plain 0600 files even when the host has a TPM that could seal them")
	peers := fs.Bool("peers", false, "turn on routes to VMs on paired hosts: the helper's peer identity is used and paired hosts are read from -peers-dir (default: off; see docs/peers.md)")
	peersDir := fs.String("peers-dir", "/var/lib/scuro", "directory with peers.json, written by the helper when you pair or remove a host")
	peerSSHDir := fs.String("peer-ssh-dir", "/var/lib/scuro-daemon/peer-ssh", "directory for this host's ssh key for ssh:// peers, with -peers")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if *requireSeal && *noSeal {
		log.Error("-require-secret-seal and -insecure-no-secret-seal contradict each other")
		return 2
	}
	if *stateDir == "" {
		log.Error("the daemon needs a persistent state directory (-state-dir) for saved VMs, secrets, network blocks and VM pauses")
		return 2
	}
	if os.Geteuid() == 0 {
		log.Error("the daemon must not run as root. Run it as the scuro user")
		return 1
	}
	users := &daemon.Users{Path: *usersFile, Self: os.Getuid(), Warn: log.Warn}
	if _, err := daemon.ReadUsersFile(*usersFile); err != nil {
		log.Warn("no usable users file. Only root can use the CLI until the file is fixed", "path", *usersFile, "err", err, "hint", "sudo scuro user add NAME")
	}

	reg := daemon.NewRegistry()
	saved, err := daemon.OpenSaved(*stateDir, log)
	if err != nil {
		log.Error("saved VMs", "path", *stateDir, "err", err, "hint", "check the saved VM directory path, owner and permissions")
		return 1
	}
	secretsDir := filepath.Join(*stateDir, "secrets")
	secrets, err := daemon.OpenSecrets(secretsDir)
	if err != nil {
		log.Error("secrets", "path", secretsDir, "err", err, "hint", "check the secrets directory path, owner and permissions")
		return 1
	}
	if code := sealSecrets(secrets, secretsDir, *requireSeal, *noSeal, log); code != 0 {
		return code
	}
	d := &daemon.Daemon{NoInspect: *noInspect, Secrets: secrets, ResetSecrets: resetSecretStore(secrets, secretsDir, *requireSeal, *noSeal), Helper: daemon.SocketHelper(*helperSock), VMs: reg, Log: log, Users: users, NoOwners: *noOwners, Saved: saved}
	secrets.NoOwners = *noOwners
	d.Controls = daemon.OpenControls(*stateDir)
	d.RecoverRuntime = true
	if *noOwners {
		log.Warn("INSECURE: VM owners are off (-insecure-no-vm-owners). Every allowed user can stop, read and forward to every VM")
	}
	if *insecure {
		log.Warn("INSECURE: secure channels are off for every VM (-insecure-no-secure-channel). Any local user can reach guest ports and impersonate the router")
	} else {
		// The root helper holds the router's key, so it survives a daemon
		// restart and the daemon can reconnect to running VMs.
		id, err := helperRouterIdentity(socketHelper(*helperSock))
		if err != nil {
			log.Error("secure channel key (is scuro-helper running and current?)", "err", err)
			return 1
		}
		d.ID = id
	}

	rt := router.New(reg, log)
	rt.TrafficBlocked = d.Controls.TrafficBlocked
	rt.VMBlocked = d.Controls.VMBlocked
	rt.GuestRestart = func(v *router.VM) error { return d.GuestRestart(v.Name, v.Owner, v.Instance) }
	d.CutTraffic = rt.CutBlocked
	rt.ID = d.ID
	rt.NoInspect = *noInspect
	rt.Secrets = secrets
	if *noInspect {
		log.Warn("read-only egress is off (-no-inspect). VMs whose policy has read_only egress rules cannot reach those destinations")
	}
	transport := vsock.NewHost()
	rt.DialVM = func(ctx context.Context, cid uint32) (net.Conn, error) {
		timeout := 5 * time.Second
		if dl, ok := ctx.Deadline(); ok {
			timeout = time.Until(dl)
		}
		return transport.Dial(cid, proto.ServicePort, timeout)
	}
	if *peers {
		if code := startPeers(rt, d, socketHelper(*helperSock), *peersDir, *peerSSHDir, log); code != 0 {
			return code
		}
	}
	d.Forward = rt.ServeHostInstance
	d.Exec = rt.ServeHostExec
	d.Revalidate = rt.Revalidate
	d.Attest = rt.Attest
	d.Shutdown = rt.Shutdown
	d.ShutdownInstance = rt.ShutdownInstance
	rt.StillRunning = d.StillRunning
	d.Stats = rt.Stats
	l, err := transport.Listen(proto.PortConnect)
	if err != nil {
		log.Error("router: vsock listen failed", "err", err, "hint", vsockHint(err))
		return 1
	}
	peer := transport.PeerCID
	defer l.Close()
	var el net.Listener
	if d.ID != nil {
		el, err = transport.Listen(proto.PortControl)
		if err != nil {
			log.Error("router: vsock listen for enrollment failed", "err", err, "hint", vsockHint(err))
			return 1
		}
		defer el.Close()
	}
	// The exclusive listeners fence out another router before recovery. Neither
	// accepts a guest until durable holds and helper-bound runtime records load.
	d.ReconcileControls()
	if err := d.RestoreRunning(); err != nil {
		log.Error("cannot read which VMs are running", "err", err)
		return 1
	}
	go func() { err := rt.Serve(l, peer); log.Error("router stopped", "err", err); os.Exit(1) }()
	if el != nil {
		go func() {
			err := rt.ServeEnroll(el, peer)
			log.Error("enrollment listener stopped", "err", err)
			os.Exit(1)
		}()
	}
	go d.Watch(2*time.Second, nil)

	log.Info("scuro daemon running", "socket", *sock, "router_port", proto.PortConnect)
	if err := d.ServeCLI(*sock); err != nil {
		log.Error("cli socket", "err", err)
		return 1
	}
	return 0
}

func logsCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	fs.Usage = flagUsage(fs, stderr)
	fs.SetOutput(stderr)
	n := fs.Int("n", 40, "number of lines from the end")
	follow := fs.Bool("f", false, "go on with new text until the VM stops (Ctrl-C ends it too)")
	instance := fs.String("instance", "", "read only the log of the VM instance with this ID")
	stdinCancel := fs.Bool("stdin-cancel", false, "with -f, end when standard input closes")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 || *n < 1 || *n > helperipc.MaxLogLines || *stdinCancel && !*follow || flagGiven(fs, "instance") && !validInstance(*instance) {
		fmt.Fprintf(stderr, "Usage: scuro logs [-f [-stdin-cancel]] [-n 1-%d] [-instance ID] NAME\n", helperipc.MaxLogLines)
		return 2
	}
	if *follow || *instance != "" {
		// Ctrl-C ends the follower, but the terminal gets a complete last line.
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if *stdinCancel {
			var cancel context.CancelFunc
			ctx, cancel = untilStdinCloses(ctx)
			defer cancel()
		}
		return followLogs(ctx, fs.Arg(0), *instance, *n, *follow, stdout, stderr)
	}
	return callDaemon(helperipc.Request{Op: helperipc.OpLogs, Name: fs.Arg(0), Lines: *n}, false, stdout, stderr)
}

// How long followLogs waits before it asks for more text: after it has all of
// it, and when more is there already.
var logPause, logPauseMore = 500 * time.Millisecond, 50 * time.Millisecond

// followLogs prints the last lines of a console log, of the boot instance when
// it is not empty. With follow it goes on with what the VM adds until this boot
// or ctx ends.
func followLogs(ctx context.Context, name, instance string, lines int, follow bool, stdout, stderr io.Writer) int {
	req := helperipc.Request{Op: helperipc.OpLogs, Name: name, Lines: lines, Follow: &helperipc.LogPosition{Instance: instance}}
	lineOpen := false // the text so far does not end with a line end
	endLine := func() {
		if lineOpen {
			io.WriteString(stdout, "\n")
		}
		lineOpen = false
	}
	tooOld := func() int {
		term.UIErr(stderr, "The running Scuro services are older than this command and cannot follow a log", "Stop the VMs, then restart the services: sudo systemctl restart scuro-helper.service scuro.service")
		return 1
	}
	for {
		resp, err := daemon.Call(app.DaemonSocket, req)
		if err != nil {
			endLine()
			// The daemon of alpha 1 hangs up on a request with a field that it
			// does not know, and answers the same request without it.
			if errors.Is(err, io.EOF) && req.Lines > 0 {
				if _, err := daemon.Call(app.DaemonSocket, helperipc.Request{Op: helperipc.OpLogs, Name: name, Lines: 1}); err == nil {
					return tooOld()
				}
			}
			app.DaemonUnreachable(stderr, err)
			return 1
		}
		if resp.Error != "" {
			endLine()
			term.UIErr(stderr, resp.Error, opHint(req, resp.Error))
			return 1
		}
		if resp.Follow == nil {
			return tooOld()
		}
		if resp.Follow.Lost {
			endLine()
			term.UIWarn(stderr, "Some text is missing here. The log grew too large, and Scuro removed its oldest part")
		}
		if resp.Log != "" {
			if _, err := io.WriteString(stdout, resp.Log); err != nil {
				return 1
			}
			lineOpen = !strings.HasSuffix(resp.Log, "\n")
		}
		if !follow {
			endLine()
			return 0
		}
		if resp.Follow.Ended {
			endLine()
			term.UINote(stderr, "%s has stopped", name)
			return 0
		}
		req.Lines, req.Follow = 0, &resp.Follow.LogPosition
		pause := logPause
		if resp.Follow.More {
			pause = logPauseMore
		}
		select {
		case <-ctx.Done():
			endLine()
			return 130
		case <-time.After(pause):
		}
	}
}

// resetSecretStore is what scuro secret reset runs in the daemon: it opens the
// host TPM again and starts a new store. A host that requires sealing never
// gets a plain store out of it, and a refusal leaves the old secrets alone.
func resetSecretStore(s *daemon.Secrets, dir string, require, off bool) func() (int, error) {
	return func() (int, error) {
		if dir == "" {
			return s.Reset(nil)
		}
		var sl daemon.Sealer
		if !off {
			tpm, closeTPM, err := openHostTPM()
			defer closeTPM()
			if err != nil && !errors.Is(err, daemon.ErrNoSealer) {
				return 0, fmt.Errorf("opening %s: %w", hostTPMDevice, err)
			}
			sl = tpm
		}
		if sl == nil && require {
			return 0, errors.New("this host requires a sealed store, and no TPM is available to seal it")
		}
		return s.Reset(sl)
	}
}

// hostTPMDevice is the kernel's TPM resource manager on the host.
const hostTPMDevice = "/dev/tpmrm0"

// sealSecrets seals the secret store to the host's TPM when it can. Without a
// TPM it carries on with plain 0600 files and says so, unless the host asked
// for a sealed store (-require-secret-seal). A sealed store that cannot be
// opened is never replaced by a plain one: it stays locked, and the daemon
// starts so that root can reset it. It returns a nonzero exit code to
// stop the daemon.
func sealSecrets(s *daemon.Secrets, dir string, require, off bool, log *slog.Logger) int {
	if dir == "" {
		return 0 // in memory only: nothing on disk to protect
	}
	if off {
		log.Warn("INSECURE: secrets are plain 0600 files (-insecure-no-secret-seal). A copied disk or backup shows them")
		return 0
	}
	sl, closeTPM, oerr := openHostTPM()
	err := s.EnableSeal(sl) // a nil sealer: no TPM, or one the scuro user cannot open
	closeTPM()
	if oerr != nil && !errors.Is(oerr, daemon.ErrNoSealer) && err != nil {
		err = fmt.Errorf("%w (opening %s: %v)", err, hostTPMDevice, oerr)
	}
	switch {
	case err == nil:
		log.Info("secrets are sealed to the host TPM", "pcr", daemon.HostSealPCR)
		return 0
	case errors.Is(err, daemon.ErrSealLocked):
		// Existing sealed secrets stay unusable and none are replaced; a VM
		// that needs one will not start. Do not fall back to plain files.
		// The daemon starts even with -require-secret-seal: a locked store
		// writes nothing, and scuro secret reset needs the daemon to answer.
		log.Error("the secret store is sealed and cannot be opened. Secrets are not available until it opens", "err", err,
			"hint", "If the Secure Boot settings changed, set them back. If not, run sudo scuro secret reset and set the secrets again")
		return 0
	case require:
		log.Error("-require-secret-seal is set, but the secret store cannot be sealed", "err", err)
		return 1
	}
	log.Warn("secrets are not sealed to a TPM (plain 0600 files). A copied disk or backup shows them", "why", err,
		"hint", "a host TPM at "+hostTPMDevice+" that the scuro user can open (group tss) enables sealing")
	return 0
}

// vsockHint says why the router cannot listen for its VMs. A kernel has one set
// of vsock ports, and all WSL distributions share one kernel.
func vsockHint(err error) string {
	if errors.Is(err, syscall.EADDRINUSE) {
		return "another Scuro uses this kernel. In WSL2, stop the other distribution with wsl --terminate NAME, because all distributions share one kernel"
	}
	return "check that the vhost_vsock module is loaded"
}
