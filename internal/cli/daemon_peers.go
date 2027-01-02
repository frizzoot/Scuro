package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"scuro/internal/channelkey"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/peer"
	"scuro/internal/router"
	"scuro/internal/strictjson"
)

// helperPeerIdentity builds this host's peer identity from the root helper's
// key: the daemon keeps only the public half and has each handshake signed by
// the helper, so a compromised daemon cannot copy the key.
func helperPeerIdentity(call callHelper) (*peer.Identity, error) {
	resp, err := call(helperipc.Request{Op: helperipc.OpPeerIdentity})
	if err != nil {
		return nil, err
	}
	if resp.Error != "" {
		return nil, errors.New(resp.Error)
	}
	pi := resp.PeerIdentity
	if pi == nil || len(pi.Public) != channelkey.PublicKeySize {
		return nil, errors.New("the helper sent no peer identity")
	}
	return peer.NewRemoteIdentity(channelkey.PublicKey(pi.Public), pi.Cert, func(msg []byte) ([]byte, error) {
		r, err := call(helperipc.Request{Op: helperipc.OpPeerSign, SignMsg: msg})
		if err != nil {
			return nil, err
		}
		if r.Error != "" {
			return nil, errors.New(r.Error)
		}
		return r.Signature, nil
	})
}

// peerSSHKey makes this host's ssh key for peers on first use and returns its
// public half. The key does nothing by itself: the other host's authorized_keys
// line for it runs only `scuro peer-stdio`, which serves the pinned peer link.
func peerSSHKey(dir, keyPath string) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if _, err := os.Stat(keyPath); errors.Is(err, os.ErrNotExist) {
		out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "scuro-peer", "-f", keyPath).CombinedOutput()
		if err != nil {
			if errors.Is(err, exec.ErrNotFound) {
				return "", errors.New("ssh-keygen is not installed (package openssh-client)")
			}
			return "", fmt.Errorf("could not make the ssh key: %v: %s", err, strings.TrimSpace(string(out)))
		}
	}
	pub, err := os.ReadFile(keyPath + ".pub")
	if err != nil {
		return "", err
	}
	f := strings.Fields(string(pub))
	if len(f) < 2 || f[0] != "ssh-ed25519" {
		return "", errors.New("the peer ssh key is not an ed25519 key")
	}
	return f[0] + " " + f[1], nil
}

// startPeers lets the router open streams to VMs on paired hosts and accept
// streams from them over their ssh login (the bridge). It opens no port. dir
// holds peers.json, which root writes after `scuro peer pair` or `scuro peer add`.
func startPeers(rt *router.Router, d *daemon.Daemon, call callHelper, dir, sshDir string, log *slog.Logger) int {
	id, err := helperPeerIdentity(call)
	if err != nil {
		log.Error("peers: no identity from the helper (is it current and its -peer-key file writable?)", "err", err)
		return 1
	}
	links := peer.NewLinks(dir)
	d.PeerRefresh = links.Refresh
	go func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		lastError := ""
		for range tick.C {
			message := ""
			if err := links.Refresh(); err != nil {
				message = err.Error()
			}
			if message != "" && message != lastError {
				log.Warn("peers: cannot read the paired hosts; closed all connections to them", "err", message)
			}
			lastError = message
		}
	}()
	dial := func(ctx context.Context, name string) (peer.Peer, error) {
		st, err := peer.LoadStore(dir)
		if err != nil {
			return peer.Peer{}, err
		}
		p, ok := st.Find(name)
		if !ok {
			return peer.Peer{}, fmt.Errorf("no peer called %s", name)
		}
		return p, nil
	}
	rt.DialPeer = func(ctx context.Context, name, from, vm string, port int, e2e bool, endorsement []byte) (net.Conn, string, []byte, error) {
		p, err := dial(ctx, name)
		if err != nil {
			return nil, peer.CodeDenied, nil, err
		}
		c, rep, err := peer.Connect(ctx, id, p, peer.Request{From: from, VM: vm, Port: port, E2E: e2e, Endorsement: endorsement})
		if err == nil {
			c, err = links.Track(c, p.Name, p.Fingerprint)
		}
		return c, rep.Code, rep.Endorsement, err
	}
	// The helper vouches for VM keys across hosts; the router only carries the
	// blobs (docs/peers.md).
	rt.EndorseVM = func(name, peerName string) ([]byte, error) {
		resp, err := call(helperipc.Request{Op: helperipc.OpPeerEndorse, Name: name, Peer: peerName})
		if err != nil {
			return nil, err
		}
		if resp.Error != "" {
			return nil, errors.New(resp.Error)
		}
		if resp.Endorsement == nil {
			return nil, errors.New("the helper did not sign the key of the VM for the other host")
		}
		return json.Marshal(resp.Endorsement)
	}
	rt.CrossCert = func(peerName string, endorsement []byte) ([]byte, error) {
		var e helperipc.Endorsement
		if strictjson.Unmarshal(endorsement, &e) != nil {
			return nil, errors.New("the other host sent a bad endorsement")
		}
		resp, err := call(helperipc.Request{Op: helperipc.OpPeerCross, Name: peerName, Endorsement: &e})
		if err != nil {
			return nil, err
		}
		if resp.Error != "" {
			return nil, errors.New(resp.Error)
		}
		return resp.Cross, nil
	}
	d.PeerPing = func(ctx context.Context, name string) (string, error) {
		p, err := dial(ctx, name)
		if err != nil {
			return "", err
		}
		return peer.Ping(ctx, id, p)
	}
	log.Info("peers enabled", "dir", dir, "fingerprint", peer.Short(id.Fingerprint()))
	logf := func(f string, a ...any) { log.Warn(fmt.Sprintf(f, a...)) }
	handle := func(c net.Conn, peerName, fingerprint string, req peer.Request, reply func(string, []byte) error) {
		tracked, err := links.Track(c, peerName, fingerprint)
		if err != nil {
			return
		}
		defer tracked.Close()
		c = tracked
		rt.ServePeerStream(c, peerName, req.From, req.VM, req.Port, req.E2E, req.Endorsement, reply)
	}
	// Paired hosts that reach this one through its ssh service arrive over the
	// CLI socket (scuro peer-stdio), so no port of its own is needed.
	bridges := make(chan struct{}, 32)
	d.PeerBridge = func(c net.Conn) error {
		select {
		case bridges <- struct{}{}:
			defer func() { <-bridges }()
		default:
			return errors.New("too many peer links")
		}
		peer.ServeConn(context.Background(), c, id, dir, localHost(), logf, handle)
		return nil
	}
	if sshDir != "" {
		keyPath := filepath.Join(sshDir, "id_ed25519")
		peer.SSH.KeyPath = keyPath
		var mu sync.Mutex
		d.PeerSSHKey = func() (string, error) {
			mu.Lock()
			defer mu.Unlock()
			return peerSSHKey(sshDir, keyPath)
		}
	}
	return 0
}
