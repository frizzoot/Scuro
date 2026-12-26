package helper

import (
	"testing"
	"time"

	"scuro/internal/channelkey"
	"scuro/internal/chansec"
	"scuro/internal/helperipc"
	"scuro/internal/peer"
)

// Peer trust changes have no daemon/helper IPC interface, even for callers
// claiming administrator authority. Only the administrator CLI writes pins.
func TestPeerTrustCannotBeChangedOverIPC(t *testing.T) {
	s, _ := crossServer(t)
	original, err := peer.LoadStore(s.cfg.PeersDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range []string{"peer-add", "peer-remove", "peer-set-address"} {
		if r := s.Do(helperipc.Request{Op: op, Name: "lab"}); r.Error == "" {
			t.Fatalf("accepted %s", op)
		}
	}
	after, err := peer.LoadStore(s.cfg.PeersDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(after.Peers) != 1 || after.Peers[0] != original.Peers[0] {
		t.Fatal("trust changed")
	}
	other, err := chansec.NewRouterKey("unpaired")
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := channelkey.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	e, err := other.Endorse("web", key, peer.Fingerprint(s.peerKey.Public), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r := s.Do(helperipc.Request{Op: helperipc.OpPeerCross, Name: "lab", Endorsement: &helperipc.Endorsement{Name: e.Name, Key: e.Key, Issued: e.Issued, Sig: e.Sig, Host: other.Public}})
	if r.Error == "" || len(r.Cross) != 0 {
		t.Fatal("accepted an unpaired host endorsement")
	}
}
