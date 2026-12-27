package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/peer"
	"scuro/internal/term"
)

var peerUsage = usageOf("peer")

func localHost() string {
	h, _ := os.Hostname()
	if h == "" {
		return "scuro-host"
	}
	return h
}

func peerCmd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, peerUsage)
		return 2
	}
	dir, err := app.PeerDir()
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	rest := args[1:]
	switch args[0] {
	case "enable", "disable":
		return peerConfigure(args[0] == "enable", rest, stdout, stderr)
	case "id":
		return peerID(dir, rest, stdout, stderr)
	case "ls":
		return peerLs(dir, rest, stdout, stderr)
	case "pair":
		return peerPair(dir, rest, stdin, stdout, stderr)
	case "add":
		return peerAdd(dir, rest, stdin, stdout, stderr)
	case "rm":
		return peerRm(dir, rest, stdout, stderr)
	case "ping":
		return peerPing(dir, rest, stdout, stderr)
	case "via":
		return peerVia(dir, rest, stdout, stderr)
	case "ssh-key":
		return peerSSHKeyCmd(rest, stdout, stderr)
	case "ssh-allow":
		return peerSSHAllow(rest, stdout, stderr)
	case "bridge":
		return peerBridge(rest, stdin, stdout, stderr)
	case "_store":
		return peerStoreCmd(rest, stdout, stderr)
	case "pair-bridge":
		return peerPairBridge(rest, stdin, stdout, stderr)
	}
	fmt.Fprint(stderr, peerUsage)
	return 2
}

func peerID(dir string, args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprint(stderr, peerUsage)
		return 2
	}
	key, err := app.HostKey()
	if err != nil {
		peerKeyError(stderr, err)
		return 1
	}
	term.WriteRows(stdout, [][2]string{
		{"Host", localHost()},
		{"Fingerprint", peer.Short(peer.Fingerprint(key))},
	})
	return 0
}

// peerKeyError explains a failure to get the host's peer key.
func peerKeyError(stderr io.Writer, err error) {
	if _, ok := err.(*net.OpError); ok {
		app.DaemonUnreachable(stderr, err)
		return
	}
	term.UIErr(stderr, term.ErrText(err), "The helper must publish a root-owned peer-identity.pub. Run scuro doctor -peers and check the scuro-helper service journal")
}

func peerLs(dir string, args []string, stdout, stderr io.Writer) int {
	args, asJSON := jsonFlag(args)
	if len(args) != 0 {
		fmt.Fprint(stderr, peerUsage)
		return 2
	}
	st, err := peer.LoadStore(dir)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	if asJSON {
		return writeJSON(stdout, stderr, "peers", st.Peers)
	}
	if len(st.Peers) == 0 {
		fmt.Fprintln(stdout, "No peers paired")
		return 0
	}
	w := len("NAME")
	for _, p := range st.Peers {
		w = max(w, len(p.Name))
	}
	fmt.Fprintf(stdout, "%-*s  %-24s  %s\n", w, "NAME", "ADDRESS", "FINGERPRINT")
	for _, p := range st.Peers {
		fmt.Fprintf(stdout, "%-*s  %-24s  %s\n", w, p.Name, app.Dash(term.Clean(p.Address)), peer.Short(p.Fingerprint))
	}
	return 0
}

// peerConfirm builds the question both operators answer.
func peerConfirm(stdin io.Reader, stdout io.Writer) func(peer.Info) bool {
	r := bufio.NewReader(stdin)
	return func(i peer.Info) bool {
		fmt.Fprintf(stdout, "\nHost         %s\nFingerprint  %s\nCheck digits %s\n\n", term.Clean(i.Host), peer.Short(i.Fingerprint), i.SAS)
		fmt.Fprint(stdout, "Do the check digits match on both hosts?"+yesNoSuffix)
		ans, _ := r.ReadString('\n')
		a := strings.ToLower(strings.TrimSpace(ans))
		return a == "y" || a == "yes"
	}
}

func savePeer(dir, name, addr string, viaSocket bool, i peer.Info, stdout, stderr io.Writer) int {
	if name == "" {
		name = peer.NickFrom(i.Host)
	}
	if addr == "" {
		addr = i.Addr
	}
	if err := changePeer(dir, "add", peer.Peer{Name: name, Address: addr, Fingerprint: i.Fingerprint}); err != nil {
		term.UIErr(stderr, term.ErrText(err), "Trust was not saved on this host. Compare scuro peer ls on both hosts before trying again")
		return 1
	}
	term.UIOK(stdout, "Paired with %s as %s", i.Host, name)
	if i.SSHKey != "" && viaSocket {
		if path, added, err := allowSSHKey(i.SSHKey); err != nil {
			term.UIWarn(stdout, "Could not allow %s to call this host over ssh: %s", name, term.ErrText(err))
		} else if added {
			term.UIOK(stdout, "Allowed %s to call this host over ssh", name)
			term.UIRows(stdout, [2]string{"Scope", "Peer link only"}, [2]string{"File", path})
		}
	}
	if resp, err := daemon.Call(app.DaemonSocket, helperipc.Request{Op: helperipc.OpPeerPing, Name: name}); err == nil && resp.Error != "" && strings.Contains(resp.Error, "not enabled") {
		term.UIWarn(stdout, "The daemon here is not started with peers on, so it cannot reach or answer %s", name)
		term.UINote(stdout, "Run scuro doctor -peers and enable with sudo scuro peer enable")
		return 0
	}
	return 0
}

// pairEnds makes this side's throwaway TLS identity and fetches the host key.
func pairEnds(stderr io.Writer) (peer.Ends, bool) {
	key, err := app.HostKey()
	if err != nil {
		peerKeyError(stderr, err)
		return peer.Ends{}, false
	}
	sess, err := peer.NewEphemeral()
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return peer.Ends{}, false
	}
	// This host's ssh key for peers, offered once both operators confirm so the
	// other host can let it call over ssh. Hosts without one offer none.
	sshKey := ""
	if resp, err := daemon.Call(app.DaemonSocket, helperipc.Request{Op: helperipc.OpPeerSSHKey}); err == nil && resp.Error == "" {
		sshKey = resp.PeerSSHKey
	}
	return peer.Ends{Session: sess, Key: key, SSHKey: sshKey}, true
}

func peerPair(dir string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("peer pair", flag.ContinueOnError)
	fs.Usage = flagUsage(fs, stderr)
	fs.SetOutput(stderr)
	as := fs.String("as", "", "name to give the other host (default: its host name)")
	secs := fs.Int("timeout", 300, "seconds to wait for the other host to connect")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return 2
	}
	if *as != "" && !peer.ValidName(*as) {
		term.UIErr(stderr, fmt.Sprintf("%q is not a valid peer name", *as))
		return 2
	}
	me, ok := pairEnds(stderr)
	if !ok {
		return 1
	}
	code, err := peer.NewCode()
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	// No port is opened: the other host logs in over ssh as this user, and
	// `scuro peer pair-bridge` joins that login to this socket.
	path, err := pairSocketPath()
	var ln net.Listener
	if err == nil {
		ln, err = listenPairSocket(path)
	}
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	defer os.Remove(path)
	where := "for the other host to connect over SSH"
	hint := fmt.Sprintf("ssh://%s@%s", currentUser(), localHost())
	term.WriteRows(stdout, [][2]string{
		{"Pairing Code", code},
		{"Fingerprint", peer.Short(peer.Fingerprint(me.Key))},
		{"Waiting", fmt.Sprintf("%ds %s", *secs, where)},
	})
	fmt.Fprintf(stdout, "On the other host, run scuro peer add %s and enter the code when prompted. Press Ctrl-C here to cancel pairing.\n", hint)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, time.Duration(*secs)*time.Second)
	defer cancel()
	info, err := peer.Listen(ctx, ln, me, code, localHost(), 0, peerConfirm(stdin, stdout))
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	return savePeer(dir, *as, "", true, info, stdout, stderr)
}

// pairSocketPath is where `scuro peer pair` waits for a login over ssh: a
// socket in the calling user's own cache directory. The ssh login runs as the
// same user, so only that user can reach it.
func pairSocketPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".cache", "scuro", "pair.sock"), nil
}

func listenPairSocket(path string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
		c.Close()
		return nil, errors.New("a pairing window is already open for this user")
	}
	os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

func currentUser() string {
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return "USER"
}

// noPairing is how peerPairBridge says that no window is open. pairFailed looks
// for it, so keep the words.
const noPairing = "No pairing is waiting for this user on this host"

// peerPairBridge joins this process's standard input and output to the
// pairing window the same user opened with `scuro peer pair`. The other host
// runs it through ssh when it pairs with `scuro peer add ssh://...`.
func peerPairBridge(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprint(stderr, peerUsage)
		return 2
	}
	path, err := pairSocketPath()
	if err != nil {
		fmt.Fprintln(stderr, term.ErrText(err))
		return 1
	}
	c, err := net.DialTimeout("unix", path, 3*time.Second)
	if err != nil {
		fmt.Fprintln(stderr, noPairing+". Start it with: scuro peer pair")
		return 1
	}
	defer c.Close()
	pump(c, stdin, stdout)
	return 0
}

// pump joins c to stdin and stdout until the far end of c is done. When stdin
// ends first it half-closes c, so what the other side still has to say is read.
func pump(c net.Conn, stdin io.Reader, stdout io.Writer) {
	in := make(chan struct{})
	out := make(chan struct{})
	go func() {
		io.Copy(c, stdin)
		if cw, ok := c.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
		close(in)
	}()
	go func() { io.Copy(stdout, c); close(out) }()
	select {
	case <-out:
	case <-in:
		select {
		case <-out:
		case <-time.After(5 * time.Second):
		}
	}
}

func peerAdd(dir string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("peer add", flag.ContinueOnError)
	fs.Usage = flagUsage(fs, stderr)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "name to give the other host (default: its host name)")
	code := fs.String("code", "", "pairing code (asked for when left out)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		if err == nil {
			fmt.Fprint(stderr, peerUsage)
		}
		return 2
	}
	if *name != "" && !peer.ValidName(*name) {
		term.UIErr(stderr, fmt.Sprintf("%q is not a valid peer name", *name))
		return 2
	}
	addr := fs.Arg(0)
	if !strings.HasPrefix(addr, peer.SSHScheme) {
		term.UIErr(stderr, "Peers are reached over ssh: use ssh://USER@HOST")
		return 2
	}
	if _, err := peer.ParseSSH(addr); err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 2
	}
	in := bufio.NewReader(stdin)
	if *code == "" {
		fmt.Fprint(stdout, "Pairing code: ")
		line, _ := in.ReadString('\n')
		*code = strings.TrimSpace(line)
	}
	if !peer.ValidCode(*code) {
		term.UIErr(stderr, "That is not a pairing code (it looks like K7QM2-XPD7R)")
		return 2
	}
	me, ok := pairEnds(stderr)
	if !ok {
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// The ssh login is this user's own (keys, password, host key prompt); it
	// only carries the pairing, which the code and the check digits
	// authenticate. The peer is then reached over ssh from here on.
	var info peer.Info
	conn, err := peer.DialUserSSH(addr, scuroBin+" peer pair-bridge")
	if err == nil {
		info, err = peer.DialConn(ctx, conn, 3*time.Minute, me, *code, localHost(), 0, peerConfirm(in, stdout))
	}
	if err != nil {
		pairFailed(stderr, addr, term.ErrText(err))
		return 1
	}
	return savePeer(dir, *name, addr, false, info, stdout, stderr)
}

// pairFailed reports a pairing that did not finish. When the ssh session ended
// before the pairing began, msg has only the last line of its errors. That line
// is from ssh, or from the command that ssh started on the other host.
func pairFailed(stderr io.Writer, addr, msg string) {
	reason, early := strings.CutPrefix(msg, "EOF (ssh: ")
	if !early {
		term.UIErr(stderr, msg)
		return
	}
	reason = strings.TrimSuffix(strings.TrimSuffix(reason, ")"), ".")
	login := "ssh " + strings.TrimPrefix(addr, peer.SSHScheme)
	if to, err := peer.ParseSSH(addr); err == nil && to.Port != "" {
		login = "ssh -p " + to.Port + " " + to.User + "@" + to.Host
	}
	switch {
	case strings.Contains(reason, noPairing):
		term.UIErr(stderr, "No pairing is waiting on the other host", "Run scuro peer pair there, as the user in "+addr+". Then run this command again with the new code")
	case strings.Contains(reason, "Host key verification failed"):
		term.UIErr(stderr, "Cannot log in to the other host: "+reason, "Run "+login+" to see the reason. If ssh reports a changed key, compare the fingerprint on the other host before you replace the saved key")
	case slices.ContainsFunc(sshLoginErrors, func(s string) bool { return strings.Contains(reason, s) }):
		term.UIErr(stderr, "Cannot log in to the other host: "+reason, "Check that this works: "+login)
	default:
		term.UIErr(stderr, "The connection ended before the pairing began: "+reason)
	}
}

// sshLoginErrors are what ssh says when it did not get as far as a login.
var sshLoginErrors = []string{"Permission denied", "Too many authentication failures", "Connection refused", "timed out", "No route to host", "Network is unreachable", "Could not resolve hostname"}

func peerRm(dir string, args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprint(stderr, peerUsage)
		return 2
	}
	if err := changePeer(dir, "remove", peer.Peer{Name: args[0]}); err != nil {
		term.UIErr(stderr, term.ErrText(err), "List peers: scuro peer ls")
		return 1
	}
	term.UIOK(stdout, "Removed peer %s", args[0])
	term.UINote(stdout, "The other host keeps its entry until it removes this host too")
	return 0
}

func peerPing(dir string, args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprint(stderr, peerUsage)
		return 2
	}
	resp, err := daemon.Call(app.DaemonSocket, helperipc.Request{Op: helperipc.OpPeerPing, Name: args[0]})
	if err != nil {
		app.DaemonUnreachable(stderr, err)
		return 1
	}
	if resp.Error != "" {
		term.UIErr(stderr, fmt.Sprintf("Cannot reach %s: %s", args[0], resp.Error), pingHint(resp.Error))
		return 1
	}
	term.UIOK(stdout, "%s answered as %s", args[0], term.Clean(resp.Log))
	return 0
}

// pingHint names the usual cause of a failed peer ping.
func pingHint(msg string) string {
	switch {
	case strings.Contains(msg, "Host key verification failed"), strings.Contains(msg, "REMOTE HOST IDENTIFICATION HAS CHANGED"):
		return "Verify the SSH host fingerprint directly on the destination before updating known_hosts"
	case strings.Contains(msg, "Permission denied"):
		return "The other host does not accept this host's ssh key yet. Show it with: scuro peer ssh-key, then on the other host: scuro peer ssh-allow KEY"
	case strings.Contains(msg, "(ssh:") && (strings.Contains(msg, "Connection refused") || strings.Contains(msg, "timed out")):
		return "ssh cannot reach the other host. Check scuro peer ls, the destination SSH service and scuro doctor -peers on both hosts"
	case strings.Contains(msg, "no ssh key"):
		return "Make this host's ssh key with: scuro peer ssh-key"
	case strings.Contains(msg, "ssh client is not installed"):
		return "Install the ssh client (package openssh-client) on this host"
	case strings.Contains(msg, "connection refused"):
		return "Check the remote SSH service and scuro doctor -peers on both hosts. Use sudo scuro peer enable if peering is disabled"
	case strings.Contains(msg, "no such peer"), strings.Contains(msg, "no peer called"):
		return "List peers: scuro peer ls"
	case strings.Contains(msg, "unknown peer"), strings.Contains(msg, "does not match"), strings.Contains(msg, "no valid reply"):
		return "Compare scuro peer id on each host with the other host’s scuro peer ls before changing trust. Restore the original identity if it changed unexpectedly"
	case strings.Contains(msg, "not enabled"):
		return "Enable peering on this installation with sudo scuro peer enable"
	}
	return "List peers: scuro peer ls"
}
