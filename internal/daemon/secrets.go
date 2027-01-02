package daemon

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"syscall"

	"scuro/internal/atomicdir"
	"scuro/internal/credential"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/secret"
	"scuro/internal/strictjson"
)

// Limits on stored secrets.
const (
	MaxSecretBytes = credential.MaxScalarBytes
	// MaxSecrets is the most the store holds. One user cannot fill it:
	// MaxSecretsPerOwner is the share of each.
	MaxSecrets         = 256
	MaxSecretsPerOwner = 64
)

// Secrets keeps the real values behind credential swap, one file per secret
// (NAME.json, 0600) in a directory only the daemon's user can enter. A value
// is never returned to a CLI caller, never put in a policy, and only ever
// leaves the host for policy-authorized requests, guest-agent swaps, or an
// explicit verify workload. Each secret has an owner, the host user who set it; only that
// user (or root) can change or remove it, and only a VM owned by the same user
// can use it.
//
// Optionally the files are sealed to the host's TPM (EnableSeal): a random
// store key is sealed in the TPM to PCR 7 (the Secure Boot state), and each
// secret is encrypted with it (AES-256-GCM, bound to the secret's name and
// owner). The files and the sealed key together are useless off this machine
// or after the boot configuration changed: a copied disk, a backup, or a
// drive taken out of the machine reveals nothing. The running daemon (and
// root on this host) can still read them: that is what swapping needs.
type Secrets struct {
	// NoOwners lets every VM use every secret, as Daemon.NoOwners lets every
	// user manage every VM. Set it before the store is used.
	NoOwners bool

	dir string
	mu  sync.Mutex
	mem map[string]storedSecret // used when dir is ""

	dek    *secret.Buffer // store key, in locked memory; nil when not sealing
	locked bool           // a sealed store exists that this run could not open
}

type storedSecret struct {
	Name     string             `json:"name"`
	Owner    int                `json:"owner"`
	Sealed   string             `json:"sealed,omitempty"` // base64(nonce || AES-GCM ciphertext)
	Set      int64              `json:"set"`
	Version  int                `json:"version,omitempty"`
	Type     credential.Kind    `json:"type,omitempty"`
	Schema   int                `json:"schema,omitempty"`
	Revision uint64             `json:"revision,omitempty"`
	Bytes    int                `json:"bytes,omitempty"`
	Payload  *credential.Record `json:"payload,omitempty"`

	sealedOnDisk bool // read from a sealed file; not stored
}

// Sealer seals a small secret to the host's TPM. *tpm.TPM satisfies it.
type Sealer interface {
	Seal(pcr int, secret []byte) ([]byte, error)
	Unseal(pcr int, blob []byte) ([]byte, error)
}

// HostSealPCR is the PCR the store key is sealed to: 7 holds the Secure Boot
// configuration, so the key opens only while it is what it was when the key
// was made.
const HostSealPCR = 7

// storeKeyFile holds the sealed store key, in the secrets directory.
const storeKeyFile = "store.key"

// ErrSealLocked means the store is sealed and this run could not open it.
var ErrSealLocked = errors.New("the secret store is locked. The TPM could not open it, or the Secure Boot state (PCR 7) changed since it was made. Run sudo scuro secret reset to start a new store")

// OpenSecrets opens the store under dir (created 0700; it must belong to this
// user and be writable by no one else), or an in-memory store when dir is "".
func OpenSecrets(dir string) (*Secrets, error) {
	s := &Secrets{dir: dir, mem: map[string]storedSecret{}}
	if dir == "" {
		return s, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || !ok || int(st.Uid) != os.Geteuid() || fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("secrets: %s must be a directory owned by uid %d that no one else can enter", dir, os.Geteuid())
	}
	return s, nil
}

// readStoredFile reads a file of the store, at most maxStoredSecretBytes+1
// bytes: the caller's decode rejects the file when it is over the limit. It must
// be a file as this store writes it: not a link, and for this user alone.
func readStoredFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.Mode().IsRegular() || int(st.Uid) != os.Geteuid() || fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s must be a file of uid %d that no one else can open", path, os.Geteuid())
	}
	return io.ReadAll(io.LimitReader(f, maxStoredSecretBytes+1))
}

func (s *Secrets) path(name string) string { return filepath.Join(s.dir, name+".json") }

func (s *Secrets) read(name string) (storedSecret, error) {
	if s.locked {
		return storedSecret{}, ErrSealLocked
	}
	if !policy.ValidName(name) {
		return storedSecret{}, fmt.Errorf("%q is not a valid secret name (1-63 chars of a-z, 0-9 and '-', starting with a letter)", name)
	}
	if s.dir == "" {
		v, ok := s.mem[name]
		if !ok {
			return v, os.ErrNotExist
		}
		return v, nil
	}
	data, err := readStoredFile(s.path(name))
	if err != nil {
		return storedSecret{}, err
	}
	v, err := decodeStoredSecret(data, name)
	if strictjson.IsNewer(err) {
		return storedSecret{}, newerSecretError(name, err)
	}
	if err != nil {
		return storedSecret{}, fmt.Errorf("secret %s: the stored file is damaged or in the removed untyped format. Root can remove it with scuro secret rm, then set it again", name)
	}
	if v.Sealed != "" {
		if s.dek == nil {
			return storedSecret{}, fmt.Errorf("secret %s cannot be opened: %w", name, ErrSealLocked)
		}
		plain, err := s.open(v)
		if err != nil {
			return storedSecret{}, fmt.Errorf("secret %s: stored file is damaged or was made on another host. Keep the file, or remove the secret as root", name)
		}
		p, err := credential.Stored([]byte(plain))
		if strictjson.IsNewer(err) {
			return storedSecret{}, newerSecretError(name, err)
		}
		if err != nil {
			return storedSecret{}, fmt.Errorf("secret %s: damaged typed payload", name)
		}
		v.Payload = &p
		v.Sealed, v.sealedOnDisk = "", true
	}
	if v.validatePlain() != nil {
		return storedSecret{}, fmt.Errorf("secret %s: stored file is damaged or has an unknown format. Keep the file, or remove the secret as root", name)
	}
	return v, nil
}

// newerSecretError says that a newer version of Scuro wrote the secret.
func newerSecretError(name string, err error) error {
	return fmt.Errorf("secret %s cannot be used: %w. Update Scuro to use it", name, err)
}

// ofAnother reports whether the file of a secret that cannot be read names
// another owner than uid.
func (s *Secrets) ofAnother(uid int, name string) bool {
	if s.dir == "" || !policy.ValidName(name) {
		return false
	}
	owner := savedOwner(s.path(name))
	return owner >= 0 && !s.mayUse(uid, owner)
}

// forUser returns err, the reason why the secret name cannot be read. Of a
// secret that belongs to another user, uid learns only that.
func (s *Secrets) forUser(uid int, name string, err error) error {
	if s.ofAnother(uid, name) {
		return fmt.Errorf("secret %s belongs to another user", name)
	}
	return err
}

// meta reads a secret file's name, owner, time and whether it is sealed,
// without opening it, so a store that cannot be opened can still be listed and
// its secrets still removed by their owners.
func (s *Secrets) meta(name string) (storedSecret, error) {
	if !policy.ValidName(name) {
		return storedSecret{}, fmt.Errorf("%q is not a valid secret name", name)
	}
	if s.dir == "" {
		v, ok := s.mem[name]
		if !ok {
			return v, os.ErrNotExist
		}
		return v, nil
	}
	data, err := readStoredFile(s.path(name))
	if err != nil {
		return storedSecret{}, err
	}
	v, err := decodeStoredSecret(data, name)
	if strictjson.IsNewer(err) {
		return storedSecret{}, newerSecretError(name, err)
	}
	if err != nil {
		return storedSecret{}, fmt.Errorf("secret %s: stored file is damaged", name)
	}
	v.sealedOnDisk = v.Sealed != ""
	return v, nil
}

func (s *Secrets) gcm() (cipher.AEAD, error) {
	blk, err := aes.NewCipher(s.dek.Bytes())
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func (s *Secrets) seal(v storedSecret) (string, error) {
	g, err := s.gcm()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	plain, err := v.plaintext()
	if err != nil {
		return "", err
	}
	defer secret.Wipe(plain)
	return base64.StdEncoding.EncodeToString(g.Seal(nonce, nonce, plain, v.associatedData())), nil
}

func (s *Secrets) open(v storedSecret) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(v.Sealed)
	if err != nil {
		return "", err
	}
	g, err := s.gcm()
	if err != nil {
		return "", err
	}
	if len(raw) < g.NonceSize() {
		return "", errors.New("short")
	}
	plain, err := g.Open(nil, raw[:g.NonceSize()], raw[g.NonceSize():], v.associatedData())
	defer secret.Wipe(plain)
	return string(plain), err
}

// EnableSeal turns on TPM sealing with sl (nil: there is no usable TPM). With
// a sealed store already on disk, it opens it; with none, it makes a store key
// and seals it, checks that the TPM gives it back, and rewrites the plain
// secret files as sealed ones. If a sealed store exists that cannot be opened
// (no TPM, a changed PCR 7), it returns an error, leaves existing sealed
// secrets unreadable and refuses new ones, rather than quietly starting a new
// store or writing plain files next to sealed ones. Without a TPM and without
// a sealed store it returns ErrNoSealer and the store stays plain.
func (s *Secrets) EnableSeal(sl Sealer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enableSealLocked(sl)
}

// enableSealLocked is EnableSeal with mu held.
func (s *Secrets) enableSealLocked(sl Sealer) error {
	if s.dir == "" {
		return errors.New("secrets are kept in memory only. Nothing to seal")
	}
	keyPath := filepath.Join(s.dir, storeKeyFile)
	blob, err := readStoredFile(keyPath)
	exists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		// There is a store key, so there are sealed secrets. Plain files must
		// not take their place.
		s.locked = true
		return fmt.Errorf("%w: %v", ErrSealLocked, err)
	}
	if sl == nil {
		if exists {
			s.locked = true
			return fmt.Errorf("%w: %v", ErrSealLocked, ErrNoSealer)
		}
		return ErrNoSealer
	}
	if exists {
		key, err := sl.Unseal(HostSealPCR, blob)
		if err == nil && len(key) != 32 {
			secret.Wipe(key)
			err = errors.New("the store key has the wrong size")
		}
		if err != nil {
			s.locked = true
			return fmt.Errorf("%w: %v", ErrSealLocked, err)
		}
		if s.dek, err = secret.FromBytes(key); err != nil {
			s.locked = true
			return fmt.Errorf("%w: %v", ErrSealLocked, err)
		}
		s.locked = false
		return s.migrate()
	}
	key, blob, err := newStoreKey(sl)
	if err != nil {
		return err
	}
	if err := writeAtomic(s.dir, keyPath, blob); err != nil {
		secret.Wipe(key)
		return err
	}
	if s.dek, err = secret.FromBytes(key); err != nil {
		return err
	}
	return s.migrate()
}

// newStoreKey makes a store key and seals it with sl. It never returns a key
// that the TPM cannot give back: that key would lock every secret away at the
// next start. The caller wipes the key.
func newStoreKey(sl Sealer) (key, blob []byte, err error) {
	key = make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, nil, err
	}
	blob, err = sl.Seal(HostSealPCR, key)
	if err != nil {
		secret.Wipe(key)
		return nil, nil, fmt.Errorf("sealing the store key: %w", err)
	}
	back, err := sl.Unseal(HostSealPCR, blob)
	if err != nil || !bytes.Equal(back, key) {
		secret.Wipe(key)
		secret.Wipe(back)
		return nil, nil, fmt.Errorf("the TPM sealed the store key but did not give it back (%v). Not using it", err)
	}
	secret.Wipe(back)
	return key, blob, nil
}

// Locked reports whether a sealed store exists that this run could not open.
// Its secrets cannot be read, used or replaced until Reset.
func (s *Secrets) Locked() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.locked
}

// resetRetained reports a committed exchange whose previous store still needs
// cleanup. The directory is private and is no longer used for credentials.
type resetRetained struct {
	path string
	err  error
}

func (e *resetRetained) Error() string {
	return fmt.Sprintf("the new secret store is active, but the old store may still be in %s: %v. Check that directory before you remove it", e.path, e.err)
}

func (e *resetRetained) Unwrap() error { return e.err }

// Reset installs a complete empty store with one directory exchange. Before
// the exchange, any error leaves the old key and files in their original
// store. Across a restart the active directory is always a complete store.
func (s *Secrets) Reset(sl Sealer) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dir == "" {
		n := len(s.mem)
		s.mem = map[string]storedSecret{}
		return n, nil
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return 0, err
	}
	count := 0
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() || (name != storeKeyFile && !strings.HasSuffix(name, ".json") && !strings.HasPrefix(name, ".tmp-")) {
			return 0, fmt.Errorf("unexpected entry %s. Check it before you reset the store", filepath.Join(s.dir, name))
		}
		if strings.HasSuffix(name, ".json") {
			count++
		}
	}
	parent := filepath.Dir(s.dir)
	stage, err := os.MkdirTemp(parent, ".scuro-secret-reset-")
	if err != nil {
		return 0, err
	}
	exchanged := false
	defer func() {
		if !exchanged {
			os.RemoveAll(stage)
		}
	}()
	var dek *secret.Buffer
	if sl != nil {
		key, blob, err := newStoreKey(sl)
		if err != nil {
			return 0, err
		}
		defer secret.Wipe(key)
		if err := writeAtomic(stage, filepath.Join(stage, storeKeyFile), blob); err != nil {
			return 0, err
		}
		dek, err = secret.FromBytes(key)
		if err != nil {
			return 0, err
		}
		defer func() {
			if !exchanged {
				dek.Destroy()
			}
		}()
	}
	if err := syncSecretDirectory(stage); err != nil {
		return 0, err
	}
	if err := atomicdir.Exchange(stage, s.dir); err != nil {
		return 0, fmt.Errorf("activate the replacement secret store: %w", err)
	}
	exchanged = true
	if s.dek != nil {
		s.dek.Destroy()
	}
	s.dek, s.locked = dek, false
	// Once the replacement is durable, it is safe to delete the previous
	// directory. On error keep it private and report where it was retained.
	if err := syncSecretDirectory(parent); err != nil {
		return 0, &resetRetained{path: stage, err: err}
	}
	if err := os.RemoveAll(stage); err != nil {
		return 0, &resetRetained{path: stage, err: err}
	}
	if err := syncSecretDirectory(parent); err != nil {
		return 0, &resetRetained{path: stage, err: err}
	}
	return count, nil
}

// ErrNoSealer means there is no TPM to seal with.
var ErrNoSealer = errors.New("no host TPM to seal the secrets with")

// Sealed reports whether new secrets are written sealed.
func (s *Secrets) Sealed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dek != nil
}

// migrate rewrites every plain secret file as a sealed one. Call with mu held.
func (s *Secrets) migrate() error {
	ents, err := os.ReadDir(s.dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		name, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !e.Type().IsRegular() {
			continue
		}
		v, err := s.read(name)
		if err != nil || v.sealedOnDisk {
			continue // damaged files are left for their owner to set again
		}
		if err := s.write(v); err != nil {
			return err
		}
	}
	return nil
}

// write stores v, sealed when sealing is on. Call with mu held.
func (s *Secrets) write(v storedSecret) error {
	if err := v.validatePlain(); err != nil {
		return err
	}
	if s.dir == "" {
		s.mem[v.Name] = v
		return nil
	}
	if s.locked {
		return ErrSealLocked
	}
	out := v
	out.Payload, out.Sealed, out.sealedOnDisk = nil, "", false
	if s.dek != nil {
		sealed, err := s.seal(v)
		if err != nil {
			return err
		}
		out.Sealed = sealed
	} else {
		out.Payload = v.Payload
	}
	data, err := json.Marshal(out)
	if err != nil {
		return err
	}
	if err := writeAtomic(s.dir, s.path(v.Name), data); err != nil {
		return err
	}
	// The rename already committed the update. A sync error leaves its
	// durability uncertain.
	if err := syncSecretDirectory(s.dir); err != nil {
		return fmt.Errorf("the secret changed, but this is possibly not saved on the disk: %w", err)
	}
	return nil
}

func syncSecretDirectory(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// writeAtomic writes data to path with mode 0600 through a temporary file.
func writeAtomic(dir, path string, data []byte) error {
	tmp, err := os.CreateTemp(dir, ".tmp-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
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
	return os.Rename(tmp.Name(), path)
}

// secretAllowed reports whether uid may change or remove a secret of owner.
func (d *Daemon) secretAllowed(uid, owner int) bool {
	return d.NoOwners || uid == 0 || uid == owner
}

func (s *Secrets) count() (int, error) {
	if s.dir == "" {
		return len(s.mem), nil
	}
	ents, err := os.ReadDir(s.dir)
	n := 0
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".json") {
			n++
		}
	}
	return n, err
}

// countOwner counts the secrets of one owner. Call with mu held.
func (s *Secrets) countOwner(owner int) (int, error) {
	names, err := s.namesLocked()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, name := range names {
		if v, err := s.meta(name); err == nil && v.Owner == owner {
			n++
		}
	}
	return n, nil
}

// secretKey names one secret of one owner; a VM can only use its owner's.
type secretKey struct {
	owner int
	name  string
}

// secretUsage lists, per secret, the running and saved VMs whose policy names
// it (sorted, without repeats).
func (d *Daemon) secretUsage() map[secretKey][]string {
	out := map[secretKey]map[string]bool{}
	add := func(k secretKey, vm string) {
		if out[k] == nil {
			out[k] = map[string]bool{}
		}
		out[k][vm] = true
	}
	if d.VMs != nil {
		for k, vms := range d.VMs.secretUsers() {
			for _, vm := range vms {
				add(k, vm)
			}
		}
	}
	if sv := d.saved(); sv != nil {
		for _, v := range sv.List() {
			p, err := policy.Parse([]byte(v.Policy))
			if err != nil {
				continue
			}
			for _, sr := range p.Network.Secrets {
				add(secretKey{v.Owner, sr.Name}, v.Name)
			}
		}
	}
	res := map[secretKey][]string{}
	for k, set := range out {
		for vm := range set {
			res[k] = append(res[k], vm)
		}
		sort.Strings(res[k])
	}
	return res
}

func (d *Daemon) removeSecret(uid int, name string) error {
	s := d.Secrets
	if s == nil {
		return errors.New("secrets are unavailable on this daemon")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.meta(name)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("there is no secret called %s", name)
	case err != nil && !policy.ValidName(name):
		return err
	case err == nil && !d.secretAllowed(uid, m.Owner), err != nil && s.ofAnother(uid, name):
		return fmt.Errorf("secret %s belongs to another user, and only its owner or root may remove it", name)
	}
	if err == nil {
		// The value can be from a newer version of Scuro too.
		if _, verr := s.read(name); strictjson.IsNewer(verr) {
			err = verr
		}
	}
	switch {
	case strictjson.IsNewer(err):
		return fmt.Errorf("%w. Nothing was removed", err)
	case err != nil && !d.secretAllowed(uid, 0):
		// A file that cannot even be read for its owner: root only.
		return fmt.Errorf("secret %s is damaged, and only root may remove it", name)
	}
	if s.dir == "" {
		delete(s.mem, name)
		return nil
	}
	if err := os.Remove(s.path(name)); err != nil {
		return err
	}
	if err := syncSecretDirectory(s.dir); err != nil {
		return fmt.Errorf("secret %s is removed, but it may be back after a power loss: %w", name, err)
	}
	return nil
}

// Get returns a header-compatible scalar for existing internal callers.
// ResolveHeader additionally enforces a policy's optional type requirement.
func (s *Secrets) Get(name string, owner int) (string, error) {
	return s.ResolveHeader(name, owner, "")
}

// mayUse reports whether a VM of vmOwner may use a secret of owner.
func (s *Secrets) mayUse(vmOwner, owner int) bool {
	return s.NoOwners || vmOwner == 0 || vmOwner == owner
}

// ResolveHeader implements router.SecretStore: the value for a VM owned
// by host user owner. The value is read fresh, so a rotated secret applies to
// the next request.
func (s *Secrets) ResolveHeader(name string, owner int, expected credential.Kind) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := s.read(name)
	if err != nil {
		return "", s.forUser(owner, name, err)
	}
	if !s.mayUse(owner, v.Owner) {
		return "", fmt.Errorf("secret %s does not belong to this VM's owner", name)
	}
	return v.headerValue(expected)
}

func (s *Secrets) ResolveBasic(name string, owner int) (credential.BasicAuth, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, err := s.read(name)
	if err != nil {
		return credential.BasicAuth{}, s.forUser(owner, name, err)
	}
	if !s.mayUse(owner, v.Owner) {
		return credential.BasicAuth{}, fmt.Errorf("secret %s does not belong to this VM's owner", name)
	}
	return v.basicValue()
}

// checkSecrets is run before a VM starts: every secret its policy names must
// exist, and belong to the VM's owner (or the owner is root / owners are off).
func (d *Daemon) checkSecrets(owner int, p *policy.Policy) error {
	if len(p.Network.Secrets) == 0 {
		return nil
	}
	if d.Secrets == nil {
		return errors.New("this policy uses network.secrets, but secrets are unavailable on this daemon")
	}
	d.Secrets.mu.Lock()
	defer d.Secrets.mu.Unlock()
	for _, r := range p.Network.Secrets {
		v, err := d.Secrets.read(r.Name)
		switch {
		case errors.Is(err, os.ErrNotExist):
			return fmt.Errorf("secret %s is not set. Set it with: scuro secret set %s", r.Name, r.Name)
		case err != nil:
			return d.Secrets.forUser(owner, r.Name, err)
		case !d.Secrets.mayUse(owner, v.Owner):
			return fmt.Errorf("secret %s belongs to another user. A VM can only use secrets of the user who starts it", r.Name)
		}
		var resolveErr error
		if r.Type == credential.UsernamePassword {
			_, resolveErr = v.basicValue()
		} else {
			_, resolveErr = v.headerValue(r.Type)
		}
		if resolveErr != nil {
			return fmt.Errorf("secret %s: %w", r.Name, resolveErr)
		}
	}
	return nil
}

// resetSecrets answers OpSecretReset. Only root may start the store over: it
// removes every user's secrets.
func (d *Daemon) resetSecrets(uid int, req helperipc.Request) helperipc.Response {
	fail := func(err error) helperipc.Response { return helperipc.Response{Error: err.Error()} }
	if uid != 0 {
		return fail(errors.New("only root may reset the secret store. Run it with sudo"))
	}
	if !reflect.DeepEqual(req, helperipc.Request{Op: req.Op}) {
		return fail(errors.New("unexpected fields for a secret store reset"))
	}
	if d.Secrets == nil {
		return fail(errors.New("secrets are unavailable on this daemon"))
	}
	reset := d.ResetSecrets
	if reset == nil {
		reset = func() (int, error) { return d.Secrets.Reset(nil) }
	}
	n, err := reset()
	var retained *resetRetained
	switch {
	case errors.As(err, &retained):
		d.Log.Error("could not remove the old secret store after a reset", "path", retained.path, "err", retained.err, "by_uid", uid)
		return fail(err)
	case err != nil:
		return fail(fmt.Errorf("the secret store was not reset, and no secret was removed: %w", err))
	}
	d.Log.Info("secret store reset", "removed", n, "by_uid", uid)
	return helperipc.Response{SecretsReset: &helperipc.SecretsReset{Removed: n, Sealed: d.Secrets.Sealed()}}
}
