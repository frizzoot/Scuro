package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/peer"
	"scuro/internal/term"
)

// scuroBin is where the package or install.sh put the CLI. The forced command
// names it in full because ssh gives that command a minimal PATH.
var scuroBin = helperipc.HostProgram("scuro")

// authorizedLine is the authorized_keys line for a paired host's key: it can
// run only the bridge to the local daemon, with no shell, terminal or
// forwarding.
func authorizedLine(key string) string {
	return fmt.Sprintf(`restrict,command="%s peer bridge" %s scuro-peer`, scuroBin, key)
}

// peerBridge joins this process's standard input and output to the daemon's
// peer link. sshd runs it for a paired host's restricted key.
func peerBridge(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprint(stderr, peerUsage)
		return 2
	}
	c, err := app.DialStream(app.DaemonSocket, helperipc.Request{Op: helperipc.OpPeerBridge})
	if err != nil {
		fmt.Fprintln(stderr, term.ErrText(err))
		return 1
	}
	defer c.Close()
	pump(c, stdin, stdout)
	return 0
}

// peerSSHKeyCmd prints this host's public ssh key for peers, and the line the
// other host adds for it.
func peerSSHKeyCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprint(stderr, peerUsage)
		return 2
	}
	resp, err := daemon.Call(app.DaemonSocket, helperipc.Request{Op: helperipc.OpPeerSSHKey})
	if err != nil {
		app.DaemonUnreachable(stderr, err)
		return 1
	}
	if resp.Error != "" {
		term.UIErr(stderr, resp.Error, "Enable peering on this installation with sudo scuro peer enable")
		return 1
	}
	term.WriteRows(stdout, [][2]string{{"Key", resp.PeerSSHKey}})
	term.UINote(stdout, "On the host that will be called, as the user peers log in as: scuro peer ssh-allow '%s'", resp.PeerSSHKey)
	return 0
}

// allowSSHKey adds a paired host's key to the calling user's authorized_keys,
// restricted to the peer bridge, and reports the file and whether the line was
// new. It needs no privileges: it is that user's own file.
func allowSSHKey(key string) (string, bool, error) {
	if !peer.ValidSSHKey(key) {
		return "", false, errors.New("that is not an ed25519 public key")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", false, err
	}
	dir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", false, err
	}
	path := filepath.Join(dir, "authorized_keys")
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return path, false, err
	}
	if strings.Contains(string(old), " "+key+" scuro-peer") {
		return path, false, nil
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return path, false, err
	}
	defer f.Close()
	prefix := ""
	if len(old) > 0 && old[len(old)-1] != '\n' {
		prefix = "\n"
	}
	if _, err := f.WriteString(prefix + authorizedLine(key) + "\n"); err != nil {
		return path, false, err
	}
	return path, true, nil
}

// peerSSHAllow adds a paired host's key to the calling user's authorized_keys,
// restricted to the peer bridge.
func peerSSHAllow(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprint(stderr, peerUsage)
		return 2
	}
	if strings.ContainsAny(strings.TrimSpace(args[0]), "\r\n") {
		term.UIErr(stderr, "Give one public key, on one line")
		return 2
	}
	key := strings.TrimSpace(args[0])
	// Accept the key with the comment the key file carries.
	if f := strings.Fields(key); len(f) >= 2 {
		key = f[0] + " " + f[1]
	}
	if !peer.ValidSSHKey(key) {
		term.UIErr(stderr, "That is not an ed25519 public key", "Copy the Key line from: scuro peer ssh-key")
		return 2
	}
	path, added, err := allowSSHKey(key)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	if !added {
		term.UIOK(stdout, "That key is already allowed in %s", path)
		return 0
	}
	term.UIOK(stdout, "Added the key to %s, limited to the peer link", path)
	return 0
}

// peerVia changes how a paired host is reached: HOST:PORT, or ssh://USER@HOST.
func peerVia(dir string, args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 {
		fmt.Fprint(stderr, peerUsage)
		return 2
	}
	if !strings.HasPrefix(args[1], peer.SSHScheme) {
		term.UIErr(stderr, "Peers are reached over ssh: use ssh://USER@HOST")
		return 2
	}
	if err := changePeer(dir, "address", peer.Peer{Name: args[0], Address: args[1]}); err != nil {
		term.UIErr(stderr, term.ErrText(err), "List peers: scuro peer ls")
		return 1
	}
	term.UIOK(stdout, "%s is now reached at %s", args[0], args[1])
	return 0
}
