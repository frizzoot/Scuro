package app

import (
	"errors"
	"os"
	"time"

	"scuro/internal/channelkey"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/peer"
)

// PeerDir is where the paired hosts are listed: /var/lib/scuro/peers.json,
// written only by the administrator CLI. SCURO_PEER_DIR changes it (for tests and
// other layouts).
func PeerDir() (string, error) {
	if d := os.Getenv("SCURO_PEER_DIR"); d != "" {
		return d, nil
	}
	return "/var/lib/scuro", nil
}

// HostKey reads the helper-published public key, independent of the daemon.
// The private key stays in the helper.
func HostKey() (channelkey.PublicKey, error) {
	dir, err := PeerDir()
	if err != nil {
		return nil, err
	}
	return peer.ReadIdentity(dir)
}

func RuntimePeerSetting() (bool, error) {
	r, err := daemon.CallTimeout(daemon.DefaultSocket, helperipc.Request{Op: helperipc.OpPeerStatus}, 2*time.Second)
	if err != nil {
		return false, err
	}
	if r.Error != "" {
		return false, errors.New(r.Error)
	}
	switch r.Log {
	case "enabled":
		return true, nil
	case "disabled":
		return false, nil
	}
	return false, errors.New("unknown daemon peering state")
}
