package helper

import (
	"errors"
	"time"

	"scuro/internal/channelkey"
	"scuro/internal/chansec"
	"scuro/internal/helperipc"
	"scuro/internal/peer"
)

// pairedHost is the host that is paired as name.
func (s *Server) pairedHost(name string) (peer.Peer, error) {
	if s.cfg.PeersDir == "" {
		return peer.Peer{}, errors.New("helper: no paired hosts")
	}
	st, err := peer.LoadStore(s.cfg.PeersDir)
	if err != nil {
		return peer.Peer{}, err
	}
	p, ok := st.Find(name)
	if !ok {
		return peer.Peer{}, errors.New("helper: no paired host is called " + name)
	}
	return p, nil
}

// endorseVM signs a statement for the paired host peerName that the running VM
// name has its end-to-end key, with the peer key that paired hosts pin. A VM
// without an end-to-end identity cannot be endorsed.
func (s *Server) endorseVM(name, peerName string) (*helperipc.Endorsement, error) {
	if s.peerKey == nil {
		return nil, errors.New("helper: no peer identity key")
	}
	to, err := s.pairedHost(peerName)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	r, ok := s.vms[name]
	var key channelkey.PublicKey
	if ok && r.ready {
		key = r.e2eKey
	}
	s.mu.Unlock()
	if !ok || len(key) != channelkey.PublicKeySize {
		return nil, errors.New("no running VM with an end-to-end identity has that name")
	}
	e, err := s.peerKey.Endorse(name, key, to.Fingerprint, time.Now())
	if err != nil {
		return nil, err
	}
	return &helperipc.Endorsement{Name: e.Name, Key: e.Key, Issued: e.Issued, Sig: e.Sig, Host: s.peerKey.Public}, nil
}

// crossCert checks that e is signed by the key pinned for the paired host
// called peerName, for this host and not long ago, and issues a certificate from this host's end-to-end CA
// that vouches for e's key as the VM e.Name on that host (name.peerName).
// Agents here trust this CA, so they accept the remote VM's key with no other
// trust root, and nothing that only carried e can have changed it.
func (s *Server) crossCert(peerName string, e *helperipc.Endorsement) ([]byte, error) {
	if s.peerCA == nil {
		return nil, errors.New("helper: no end-to-end CA key")
	}
	if s.peerKey == nil {
		return nil, errors.New("helper: no peer identity key")
	}
	if e == nil || len(e.Host) != channelkey.PublicKeySize {
		return nil, errors.New("helper: the signature of the other host is missing")
	}
	p, err := s.pairedHost(peerName)
	if err != nil {
		return nil, err
	}
	if peer.Fingerprint(channelkey.PublicKey(e.Host)) != p.Fingerprint {
		return nil, errors.New("helper: that endorsement is not from the host paired as " + peerName)
	}
	said := chansec.Endorsement{Name: e.Name, Key: e.Key, Issued: e.Issued, Sig: e.Sig}
	if err := chansec.VerifyEndorsement(channelkey.PublicKey(e.Host), said, peer.Fingerprint(s.peerKey.Public), time.Now()); err != nil {
		return nil, err
	}
	return s.peerCA.IssueCross(e.Name, peerName, channelkey.PublicKey(e.Key), e.Issued)
}
