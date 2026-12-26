package helper

import (
	"encoding/hex"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"scuro/internal/channelkey"
	"scuro/internal/chansec"
	"scuro/internal/helperipc"
	"scuro/internal/peer"
)

func peersServer(t *testing.T) (*Server, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	return &Server{cfg: Config{PeersDir: dir, TrustCallerOwnedFiles: true}, log: slog.New(slog.NewTextHandler(os.Stderr, nil))}, dir
}

// crossServer is a helper that pairs with one host, "lab", whose peer key is
// returned, and that runs one VM, "app", with an end-to-end key.
func crossServer(t *testing.T) (s *Server, lab *chansec.RouterKey) {
	t.Helper()
	s, dir := peersServer(t)
	var err error
	if s.peerCA, err = chansec.NewPeerCA(); err != nil {
		t.Fatal(err)
	}
	if s.peerKey, err = chansec.NewRouterKey("peer.scuro"); err != nil {
		t.Fatal(err)
	}
	if lab, err = chansec.NewRouterKey("peer.scuro"); err != nil {
		t.Fatal(err)
	}
	if err := (&peer.Store{Version: 2, Peers: []peer.Peer{{Name: "lab", Fingerprint: peer.Fingerprint(lab.Public)}}}).Save(dir); err != nil {
		t.Fatal(err)
	}
	appKey, _, _ := channelkey.GenerateKey()
	s.vms = map[string]*running{"app": {ready: true, e2eKey: appKey}, "plain": {ready: true}, "starting": {e2eKey: appKey}}
	return s, lab
}

func TestEndorseVM(t *testing.T) {
	s, lab := crossServer(t)
	e, err := s.endorseVM("app", "lab")
	if err != nil {
		t.Fatal(err)
	}
	said := chansec.Endorsement{Name: e.Name, Key: e.Key, Issued: e.Issued, Sig: e.Sig}
	if err := chansec.VerifyEndorsement(s.peerKey.Public, said, peer.Fingerprint(lab.Public), time.Now()); err != nil {
		t.Fatalf("endorsement does not verify under the peer key: %v", err)
	}
	if !channelkey.PublicKey(e.Host).Equal(s.peerKey.Public) || e.Name != "app" {
		t.Errorf("endorsement: %+v", e)
	}
	for _, name := range []string{"plain", "starting", "nope", ""} {
		if _, err := s.endorseVM(name, "lab"); err == nil {
			t.Errorf("endorsed %q", name)
		}
	}
	for _, host := range []string{"", "other"} {
		if _, err := s.endorseVM("app", host); err == nil {
			t.Errorf("endorsed for %q, which is not paired", host)
		}
	}
	s.peerKey = nil
	if _, err := s.endorseVM("app", "lab"); err == nil {
		t.Error("endorsed without a peer key")
	}
}

func TestCrossCert(t *testing.T) {
	s, lab := crossServer(t)
	key, _, _ := channelkey.GenerateKey()
	self := peer.Fingerprint(s.peerKey.Public)
	by := func(k *chansec.RouterKey, to string, when time.Time) *helperipc.Endorsement {
		t.Helper()
		e, err := k.Endorse("web", key, to, when)
		if err != nil {
			t.Fatal(err)
		}
		return &helperipc.Endorsement{Name: e.Name, Key: e.Key, Issued: e.Issued, Sig: e.Sig, Host: k.Public}
	}
	now := time.Now()
	e := by(lab, self, now)
	der, err := s.crossCert("lab", e)
	if err != nil {
		t.Fatal(err)
	}
	got, err := chansec.CheckCross(der, s.peerCA.Public, chansec.CrossName("web", "lab"), time.Now())
	if err != nil || !got.Equal(key) {
		t.Fatalf("certificate does not vouch for the key: %v", err)
	}

	stranger, _ := chansec.NewRouterKey("peer.scuro")
	other, _, _ := channelkey.GenerateKey()
	tamperedName, tamperedKey := *e, *e
	tamperedName.Name = "db"
	tamperedKey.Key = other
	// An old statement with a new time.
	renewed := *by(lab, self, now.Add(-24*time.Hour))
	renewed.Issued = now.Unix()
	// A stranger signs and names itself as the host: its fingerprint is not the
	// one pinned for "lab".
	forged := by(stranger, self, now)
	// The paired host's key named as host, but signed by the stranger.
	wrongSig := by(stranger, self, now)
	wrongSig.Host = lab.Public
	for name, tc := range map[string]struct {
		peer string
		e    *helperipc.Endorsement
	}{
		"unknown peer":        {"nobody", e},
		"no endorsement":      {"lab", nil},
		"no host key":         {"lab", &helperipc.Endorsement{Name: e.Name, Key: e.Key, Sig: e.Sig}},
		"changed name":        {"lab", &tamperedName},
		"changed key":         {"lab", &tamperedKey},
		"signed by stranger":  {"lab", forged},
		"signature not valid": {"lab", wrongSig},
		"for another host":    {"lab", by(lab, peer.Fingerprint(stranger.Public), now)},
		"old":                 {"lab", by(lab, self, now.Add(-2*chansec.EndorsementLife))},
		"from the future":     {"lab", by(lab, self, now.Add(2*chansec.EndorsementLife))},
		"old with a new time": {"lab", &renewed},
	} {
		if der, err := s.crossCert(tc.peer, tc.e); err == nil || der != nil {
			t.Errorf("%s: issued a certificate", name)
		}
	}
	if _, err := s.crossCert("lab", by(lab, self, now.Add(-chansec.EndorsementLife/2))); err != nil {
		t.Errorf("clocks that differ a little: %v", err)
	}
	s.peerCA = nil
	if _, err := s.crossCert("lab", e); err == nil {
		t.Error("issued a certificate without a CA")
	}
}

func TestHelperPublishesItsOwnPublicIdentity(t *testing.T) {
	dir := t.TempDir()
	s := newServer(Config{PeerKeyPath: filepath.Join(dir, "key"), PeersDir: dir, TrustCallerOwnedFiles: true}, slog.New(slog.NewTextHandler(os.Stderr, nil)), "")
	if s.peerKey == nil {
		t.Fatal("peer key missing")
	}
	b, err := os.ReadFile(filepath.Join(dir, peer.PublicIdentityFile))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != hex.EncodeToString(s.peerKey.Public)+"\n" {
		t.Fatal("helper published a different public identity")
	}
}
