package cli

import (
	"errors"
	"fmt"
	"io"
	"os"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/imagebuild"
	"scuro/internal/peer"
	"scuro/internal/term"
)

// Only an administrator process writes peer trust. Running pairing as the
// original user preserves that user's SSH keys and restricted authorized_keys.
// The daemon cannot authorize this write by asserting a caller UID to its helper.
func changePeer(dir, action string, entry peer.Peer) error {
	return (imagebuild.ExecRunner{}).Run(imagebuild.Cmd{
		Argv: []string{scuroBin, "peer", "_store", action, dir, entry.Name, entry.Address, entry.Fingerprint},
		Sudo: os.Geteuid() != 0,
	})
}

// peerStoreCmd is the fixed-argument administrator commit after confirmation.
// It is not an IPC operation and accepts no private key or pairing secret.
func peerStoreCmd(args []string, stdout, stderr io.Writer) int {
	if os.Geteuid() != 0 {
		term.UIErr(stderr, "Changing trusted hosts requires administrator permission", "Use scuro peer pair, add, rm or via. Sudo authorizes only the trust update")
		return 1
	}
	if len(args) != 5 {
		term.UIErr(stderr, "Invalid peer store update")
		return 2
	}
	err := peer.UpdateStore(args[1], args[0], peer.Peer{Name: args[2], Address: args[3], Fingerprint: args[4]})
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	// The daemon reloads only the root-owned file. This notification carries
	// no trust assertions; a bounded watcher also catches manual/offline edits.
	resp, err := daemon.Call(app.DaemonSocket, helperipc.Request{Op: helperipc.OpPeerRefresh})
	if err != nil || resp.Error != "" {
		if err == nil {
			err = errors.New(resp.Error)
		}
		term.UIWarn(stderr, "Saved the trust. Cannot refresh the daemon: %s", term.ErrText(err))
	}
	fmt.Fprintln(stdout, "Peer trust updated")
	return 0
}
