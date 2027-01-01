package peer

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"scuro/internal/strictjson"
)

const (
	storeVersion = 2
	storeFile    = "peers.json"
	maxStoreSize = 1 << 20
	maxPeers     = 64
)

var nameRE = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,29}[a-z0-9])?$`)

// Peer is one paired host. Address may be empty for a host that paired by
// connecting to this one and did not say where it listens.
type Peer struct {
	Name        string    `json:"name"`
	Address     string    `json:"address,omitempty"`
	Fingerprint string    `json:"fingerprint"`
	PairedAt    time.Time `json:"paired_at"`
}

// Store is the list of paired hosts, kept in a strict JSON file.
type Store struct {
	Version int    `json:"version"`
	Peers   []Peer `json:"peers"`
}

// ValidName reports whether s can be a peer's nickname.
func ValidName(s string) bool { return nameRE.MatchString(s) }

// NickFrom makes a valid nickname from a host name, or "" if nothing is left.
func NickFrom(host string) string {
	var out []byte
	for _, c := range []byte(host) {
		switch {
		case c >= 'A' && c <= 'Z':
			out = append(out, c+32)
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			out = append(out, c)
		case c == '-', c == '.', c == '_':
			if len(out) > 0 {
				out = append(out, '-')
			}
		}
		if len(out) == 31 {
			break
		}
	}
	n := string(bytes.TrimLeft(bytes.Trim(out, "-"), "0123456789-"))
	if len(n) > 31 {
		n = strings.TrimRight(n[:31], "-")
	}
	return n
}

func (p Peer) validate() error {
	if !ValidName(p.Name) {
		return fmt.Errorf("peer name %q must be 1-31 characters: a-z, 0-9 and -, starting with a letter and not ending with -", p.Name)
	}
	if !ValidFingerprint(p.Fingerprint) {
		return fmt.Errorf("peer %s: bad fingerprint", p.Name)
	}
	if len(p.Address) > 512 || strings.ContainsAny(p.Address, " \t\r\n\x00") {
		return fmt.Errorf("peer %s: invalid address", p.Name)
	}
	if strings.HasPrefix(p.Address, SSHScheme) {
		if _, err := ParseSSH(p.Address); err != nil {
			return fmt.Errorf("peer %s: %w", p.Name, err)
		}
	} else if p.Address != "" {
		host, port, err := net.SplitHostPort(p.Address)
		n, perr := strconv.Atoi(port)
		if err != nil || host == "" || perr != nil || n < 1 || n > 65535 {
			return fmt.Errorf("peer %s: address %q must be HOST:PORT (1-65535) or ssh://USER@HOST", p.Name, p.Address)
		}
	}
	return nil
}

func (s *Store) validate() error {
	if err := strictjson.Version(s.Version, storeVersion); err != nil {
		return fmt.Errorf("peers file: %w", err)
	}
	if s.Version != storeVersion {
		return fmt.Errorf("peers file version %d is not supported", s.Version)
	}
	if len(s.Peers) > maxPeers {
		return fmt.Errorf("more than %d peers", maxPeers)
	}
	names := map[string]bool{}
	fps := map[string]bool{}
	for _, p := range s.Peers {
		if err := p.validate(); err != nil {
			return err
		}
		if names[p.Name] {
			return fmt.Errorf("peer name %s is listed twice", p.Name)
		}
		if fps[p.Fingerprint] {
			return fmt.Errorf("peer %s repeats another peer's key", p.Name)
		}
		names[p.Name], fps[p.Fingerprint] = true, true
	}
	return nil
}

// LoadStore reads dir's peers file. A missing file is an empty store.
func LoadStore(dir string) (*Store, error) {
	f, err := os.OpenFile(filepath.Join(dir, storeFile), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return &Store{Version: storeVersion}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	uid := st.Sys().(*syscall.Stat_t).Uid
	if !st.Mode().IsRegular() || st.Mode().Perm()&0o022 != 0 || (uid != 0 && uid != uint32(os.Geteuid())) {
		return nil, errors.New("peers file must be regular, administrator-owned and not writable by others")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxStoreSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxStoreSize {
		return nil, errors.New("peers file is too large")
	}
	return parseStore(b)
}

func parseStore(b []byte) (*Store, error) {
	var s Store
	if err := strictjson.Stored(b, &s); err != nil {
		return nil, fmt.Errorf("peers file: %w", err)
	}
	if err := s.validate(); err != nil {
		return nil, err
	}
	return &s, nil
}

// Marshal returns the file's contents.
func (s *Store) Marshal() ([]byte, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	sort.Slice(s.Peers, func(i, j int) bool { return s.Peers[i].Name < s.Peers[j].Name })
	b, err := json.MarshalIndent(s, "", "  ")
	return append(b, '\n'), err
}

// StoreFile is the name of the peers file inside its directory.
const StoreFile = storeFile

// Save writes the store to dir (mode 0644: it holds public keys only, and the
// daemon reads it) by replacing the file whole.
func (s *Store) Save(dir string) error {
	b, err := s.Marshal()
	if err != nil {
		return err
	}
	return writePublicFile(dir, storeFile, b)
}

// writePublicFile publishes public identity/trust metadata atomically and
// durably. Production writers run as root in an administrator-owned directory.
func writePublicFile(dir, name string, b []byte) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".peers-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, name)); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Find returns the peer called name.
func (s *Store) Find(name string) (Peer, bool) {
	for _, p := range s.Peers {
		if p.Name == name {
			return p, true
		}
	}
	return Peer{}, false
}

// ByFingerprint returns the peer with the given key.
func (s *Store) ByFingerprint(fp string) (Peer, bool) {
	for _, p := range s.Peers {
		if p.Fingerprint == fp {
			return p, true
		}
	}
	return Peer{}, false
}

// Add records a new peer. Names and keys must both be new, so pairing never
// silently replaces a host.
func (s *Store) Add(p Peer) error {
	if err := p.validate(); err != nil {
		return err
	}
	if _, ok := s.Find(p.Name); ok {
		return fmt.Errorf("a peer called %s already exists", p.Name)
	}
	if q, ok := s.ByFingerprint(p.Fingerprint); ok {
		return fmt.Errorf("that host is already paired as %s", q.Name)
	}
	s.Peers = append(s.Peers, p)
	return s.validate()
}

// SetAddress changes where the peer called name is reached and reports
// whether it exists. The address is checked like any other.
func (s *Store) SetAddress(name, addr string) error {
	for i, p := range s.Peers {
		if p.Name == name {
			p.Address = addr
			if err := p.validate(); err != nil {
				return err
			}
			s.Peers[i] = p
			return nil
		}
	}
	return fmt.Errorf("no peer called %s", name)
}

// Remove deletes the peer called name and reports whether it existed.
func (s *Store) Remove(name string) bool {
	for i, p := range s.Peers {
		if p.Name == name {
			s.Peers = append(s.Peers[:i], s.Peers[i+1:]...)
			return true
		}
	}
	return false
}
