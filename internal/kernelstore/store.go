package kernelstore

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"scuro/internal/imagesig"
	"scuro/internal/strictjson"
)

// Store holds immutable generations and one atomically published selection per
// kind. It never removes generations or alters an image, VM, vault or module key.
type Store struct {
	Dir, KeysDir string
	requireRoot  bool
	arch         string // architecture of the host. Empty: that of this program
}

var ErrNotInstalled = errors.New("signed kernel is not installed")

func New(dir, keys string) *Store { return &Store{Dir: dir, KeysDir: keys, requireRoot: true} }
func Default() *Store             { return New(DefaultDir, DefaultKeys) }

type selection struct {
	Schema  int    `json:"schema_version"`
	Digest  string `json:"manifest_sha256"`
	Release uint64 `json:"release"`
}

func owned(path string, root bool) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 || (!st.IsDir() && !st.Mode().IsRegular()) {
		return fmt.Errorf("kernel: unsafe path %s", path)
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	if !ok || root && stat.Uid != 0 {
		return fmt.Errorf("kernel: unsafe owner for %s", path)
	}
	if st.Mode().Perm()&0022 != 0 {
		// A root-owned sticky /tmp parent cannot replace another owner's child.
		if !st.IsDir() || st.Mode()&os.ModeSticky == 0 || root && stat.Uid != 0 {
			return fmt.Errorf("kernel: writable path %s", path)
		}
	}
	return nil
}

func checkedPath(path string, root bool) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	p := "/"
	for _, part := range strings.Split(strings.TrimPrefix(abs, "/"), "/") {
		if part == "" {
			continue
		}
		p = filepath.Join(p, part)
		if err := owned(p, root); err != nil {
			return err
		}
	}
	return nil
}

func mkdir(path string, root bool) error {
	parent := filepath.Dir(path)
	if err := checkedPath(parent, root); err != nil {
		return err
	}
	err := os.Mkdir(path, 0755)
	if err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err == nil {
		if err := os.Chmod(path, 0755); err != nil {
			return err
		}
		if err := syncDir(path); err != nil {
			return err
		}
		if err := syncDir(parent); err != nil {
			return err
		}
	}
	if err := checkedPath(path, root); err != nil {
		return err
	}
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return errors.New("kernel: expected store directory")
	}
	return nil
}

// ErrNoPublisherKeys means that no publisher is trusted on this host yet.
var ErrNoPublisherKeys = errors.New("no trusted kernel publishers on this host")

// Keys reads only separately configured kernel publisher keys. Image signing
// keys and the build's module-signing private key are never imported implicitly.
func (s *Store) Keys() ([]imagesig.PublicKey, error) {
	if _, err := os.Lstat(s.KeysDir); errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNoPublisherKeys
	}
	if err := checkedPath(s.KeysDir, s.requireRoot); err != nil {
		return nil, fmt.Errorf("kernel publisher keys: %w", err)
	}
	entries, err := os.ReadDir(s.KeysDir)
	if err != nil {
		return nil, err
	}
	var keys []imagesig.PublicKey
	seen := map[string]bool{}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".pub") {
			continue
		}
		path := filepath.Join(s.KeysDir, entry.Name())
		if err := checkedPath(path, s.requireRoot); err != nil {
			return nil, err
		}
		data, err := readFile(path, 16384)
		if err != nil {
			return nil, err
		}
		key, err := imagesig.ParsePublic(data)
		if err != nil {
			return nil, fmt.Errorf("kernel publisher key %s: %w", path, err)
		}
		if seen[key.ID] {
			return nil, errors.New("kernel: duplicate publisher key")
		}
		seen[key.ID] = true
		keys = append(keys, key)
		if len(keys) > 128 {
			return nil, errors.New("kernel: too many publisher keys")
		}
	}
	if len(keys) == 0 {
		return nil, ErrNoPublisherKeys
	}
	return keys, nil
}

// NextRelease is the lowest release number a new bundle of kind can carry on
// this host: one above both the selected release and every retained one.
func (s *Store) NextRelease(kind string) (uint64, error) {
	if !Kind(kind) {
		return 0, errors.New("kernel: expected cpu or gpu")
	}
	floor, err := s.retainedFloor(kind)
	if err != nil {
		return 0, err
	}
	current, err := s.readSelection(kind)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	if err == nil {
		floor = max(floor, current.Release)
	}
	if floor >= MaxRelease {
		return 0, errors.New("kernel: no release number is left")
	}
	return floor + 1, nil
}

func (s *Store) readSelection(kind string) (selection, error) {
	var out selection
	if !Kind(kind) {
		return out, errors.New("kernel: expected cpu or gpu")
	}
	path := filepath.Join(s.Dir, kind, "current.json")
	if err := checkedPath(path, s.requireRoot); err != nil {
		return out, err
	}
	data, err := readFile(path, 4096)
	if err != nil {
		return out, err
	}
	if err := strictjson.Unmarshal(data, &out); err != nil {
		return out, err
	}
	if out.Schema != 1 || !hexRE.MatchString(out.Digest) || out.Release == 0 || out.Release > MaxRelease {
		return out, errors.New("kernel: invalid selected generation")
	}
	return out, nil
}

func (s *Store) generation(kind, digest string, keys []imagesig.PublicKey) (*Info, error) {
	dir := filepath.Join(s.Dir, kind, "generations", digest)
	if err := checkedPath(dir, s.requireRoot); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if _, ok := sizes[entry.Name()]; !ok {
			return nil, errors.New("kernel: unexpected generation artifact")
		}
		if err := checkedPath(filepath.Join(dir, entry.Name()), s.requireRoot); err != nil {
			return nil, err
		}
	}
	info, err := Verify(dir, kind, keys)
	if err != nil {
		return nil, err
	}
	if info.Digest != digest {
		return nil, errors.New("kernel: generation identity mismatch")
	}
	return info, nil
}

// Current rechecks current trust and all selected bytes. A label or version
// suffix alone never establishes that a kernel is an authenticated default.
func (s *Store) Current(kind string) (*Info, error) {
	record, err := s.readSelection(kind)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrNotInstalled, kind)
		}
		return nil, err
	}
	keys, err := s.Keys()
	if err != nil {
		return nil, err
	}
	info, err := s.generation(kind, record.Digest, keys)
	if err != nil {
		return nil, err
	}
	if info.Release != record.Release {
		return nil, errors.New("kernel: selected release differs from the retained generation")
	}
	return info, nil
}

// Retained verifies the exact kernel bytes recorded by an existing boot.
// It does not change the selected generation or override publisher revocation.
func (s *Store) Retained(kind, kernelSHA string) (*Info, error) {
	if !Kind(kind) || !hexRE.MatchString(kernelSHA) {
		return nil, errors.New("kernel: invalid retained kernel kind or digest")
	}
	keys, err := s.Keys()
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(s.Dir, kind, "generations")
	if err := checkedPath(dir, s.requireRoot); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	if len(entries) > 10000 {
		return nil, errors.New("kernel: too many retained generations")
	}
	var verificationErr error
	for _, entry := range entries {
		if !entry.IsDir() || !hexRE.MatchString(entry.Name()) {
			continue
		}
		path := filepath.Join(dir, entry.Name(), "manifest.json")
		if err := checkedPath(path, s.requireRoot); err != nil {
			continue
		}
		data, err := readFile(path, sizes["manifest.json"])
		var m Manifest
		if err != nil || strictjson.Unmarshal(data, &m) != nil || m.KernelSHA256 != kernelSHA {
			continue
		}
		info, err := s.generation(kind, entry.Name(), keys)
		if err == nil && info.KernelSHA256 == kernelSHA {
			return info, nil
		}
		if err != nil {
			verificationErr = err
		}
	}
	if verificationErr != nil {
		return nil, fmt.Errorf("kernel: retained %s kernel could not be verified: %w", kind, verificationErr)
	}
	return nil, fmt.Errorf("kernel: retained %s kernel %s is unavailable", kind, kernelSHA)
}

func syncDir(path string) error {
	d, err := os.Open(path)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// retainedFloor preserves the maximum observed signed release even when an
// install stopped after retaining its generation but before selecting it. Old
// publisher revocation does not erase that floor. Damage refuses, never guesses.
func (s *Store) retainedFloor(kind string) (uint64, error) {
	dir := filepath.Join(s.Dir, kind, "generations")
	if err := checkedPath(dir, s.requireRoot); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	if len(entries) > 10000 {
		return 0, errors.New("kernel: too many retained generations")
	}
	var floor uint64
	for _, entry := range entries {
		if !hexRE.MatchString(entry.Name()) || !entry.IsDir() {
			return 0, errors.New("kernel: uncertain retained generation")
		}
		path := filepath.Join(dir, entry.Name(), "manifest.json")
		if err := checkedPath(path, s.requireRoot); err != nil {
			return 0, err
		}
		data, err := readFile(path, sizes["manifest.json"])
		if err != nil {
			return 0, err
		}
		var m Manifest
		if sum(data) != entry.Name() {
			return 0, errors.New("kernel: retained manifest identity changed")
		}
		if err := strictjson.Unmarshal(data, &m); err != nil {
			return 0, err
		}
		if err := m.validate(kind); err != nil {
			return 0, err
		}
		floor = max(floor, m.Release)
	}
	return floor, nil
}

// Install consumes a bounded signed bundle as data. Root CLI authorization is
// enforced by its caller; RequireRoot ownership checks are always on in the CLI.
// Old generations survive success, interruption and failed activation.
func (s *Store) Install(kind string, input io.Reader) (*Info, error) {
	if !Kind(kind) {
		return nil, errors.New("kernel: expected cpu or gpu")
	}
	// No privileged changes happen until publisher trust is present and safe.
	if _, err := s.Keys(); err != nil {
		return nil, err
	}
	if err := mkdir(s.Dir, s.requireRoot); err != nil {
		return nil, err
	}
	base := filepath.Join(s.Dir, kind)
	if err := mkdir(base, s.requireRoot); err != nil {
		return nil, err
	}
	generations := filepath.Join(base, "generations")
	if err := mkdir(generations, s.requireRoot); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(base, ".lock")
	lock, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	if err := checkedPath(lockPath, s.requireRoot); err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return nil, err
	}
	stage, err := os.MkdirTemp(base, ".pending-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(stage) // only this call's private extraction, never retained generations
	if err := Unpack(input, stage); err != nil {
		return nil, err
	}
	keys, err := s.Keys()
	if err != nil {
		return nil, err
	}
	next, err := Verify(stage, kind, keys)
	if err != nil {
		return nil, err
	}
	if _, err := s.checkRelease(kind, next, keys); err != nil {
		return nil, err
	}

	target := filepath.Join(generations, next.Digest)
	if _, err := os.Lstat(target); err == nil {
		if _, err := s.generation(kind, next.Digest, keys); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	} else {
		if err := os.Chmod(stage, 0755); err != nil {
			return nil, err
		}
		if err := syncDir(stage); err != nil {
			return nil, err
		}
		if err := os.Rename(stage, target); err != nil {
			return nil, err
		}
		if err := syncDir(generations); err != nil {
			return nil, fmt.Errorf("kernel: generation retained, selection unchanged: %w", err)
		}
	}
	// Revalidate trust immediately before activation, including an existing target.
	keys, err = s.Keys()
	if err != nil {
		return nil, err
	}
	next, err = s.generation(kind, next.Digest, keys)
	if err != nil {
		return nil, err
	}
	record := selection{Schema: 1, Digest: next.Digest, Release: next.Release}
	data, err := json.Marshal(record)
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')
	f, err := os.CreateTemp(base, ".current-")
	if err != nil {
		return nil, err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	_, writeErr := f.Write(data)
	modeErr := f.Chmod(0644)
	syncErr := f.Sync()
	closeErr := f.Close()
	if err := errors.Join(writeErr, modeErr, syncErr, closeErr); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, filepath.Join(base, "current.json")); err != nil {
		return nil, err
	}
	if err := syncDir(base); err != nil {
		return nil, fmt.Errorf("kernel: selection may have changed. Inspect status before retrying: %w", err)
	}
	return next, nil
}

// UpdatePlan describes admission at one instant. Preview grants no authorization
// for a later install: Install repeats the same checks under its per-kind lock.
type UpdatePlan struct {
	PreviousVersion string `json:"previous_version,omitempty"`
	PreviousError   string `json:"previous_error,omitempty"`
	Action          string `json:"action"`
	PreviousRelease uint64 `json:"previous_release,omitempty"`
	ReleaseFloor    uint64 `json:"release_floor"`
	Kernel          *Info  `json:"kernel"`
}

// Preview verifies a bundle and its install eligibility without writing the
// configured store. Only this call's private temporary extraction is created.
func (s *Store) Preview(kind string, input io.Reader) (*UpdatePlan, error) {
	if !Kind(kind) {
		return nil, errors.New("kernel: expected cpu or gpu")
	}
	keys, err := s.Keys()
	if err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp("", "scuro-kernel-preview.")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	if err := Unpack(input, tmp); err != nil {
		return nil, err
	}
	next, err := Verify(tmp, kind, keys)
	if err != nil {
		return nil, err
	}
	plan, err := s.checkRelease(kind, next, keys)
	if err != nil {
		return nil, err
	}
	next.Path = "" // the temporary extraction is not an installed generation
	return plan, nil
}

// ReadBundle verifies a signed kernel bundle against the trusted publishers of
// this host. Unlike Preview, it does not compare its release with the
// installed ones.
func (s *Store) ReadBundle(kind string, input io.Reader) (*Info, error) {
	if !Kind(kind) {
		return nil, errors.New("kernel: expected cpu or gpu")
	}
	keys, err := s.Keys()
	if err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp("", "scuro-kernel-bundle.")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	if err := Unpack(input, tmp); err != nil {
		return nil, err
	}
	info, err := Verify(tmp, kind, keys)
	if err != nil {
		return nil, err
	}
	info.Path = ""
	return info, nil
}

// CheckHost refuses a kernel for computers of another architecture than this
// host. A signature does not say that: a host can read and verify the kernels of
// all architectures.
func (s *Store) CheckHost(k *Info) error {
	arch := s.arch
	if arch == "" {
		arch = runtime.GOARCH
	}
	if k.Architecture != arch {
		return fmt.Errorf("kernel: this release is for %s, and this host needs %s", k.Architecture, arch)
	}
	return nil
}

func (s *Store) checkRelease(kind string, next *Info, keys []imagesig.PublicKey) (*UpdatePlan, error) {
	if err := s.CheckHost(next); err != nil {
		return nil, err
	}
	floor, err := s.retainedFloor(kind)
	if err != nil {
		return nil, err
	}
	current, err := s.readSelection(kind)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		floor = max(floor, current.Release)
	}
	if next.Release < floor {
		return nil, fmt.Errorf("kernel: release %d is below retained floor %d", next.Release, floor)
	}
	// A different artifact at the same release would erase release identity.
	generations := filepath.Join(s.Dir, kind, "generations")
	entries, err := os.ReadDir(generations)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, entry := range entries {
		data, err := readFile(filepath.Join(generations, entry.Name(), "manifest.json"), sizes["manifest.json"])
		if err != nil {
			return nil, err
		}
		var old Manifest
		if err := strictjson.Unmarshal(data, &old); err != nil {
			return nil, err
		}
		if old.Release == next.Release && entry.Name() != next.Digest {
			return nil, errors.New("kernel: release already identifies a different generation")
		}
	}
	// An exact retry must not hide damage to the already retained target.
	if _, err := os.Lstat(filepath.Join(generations, next.Digest)); err == nil {
		if _, err := s.generation(kind, next.Digest, keys); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	action := "install"
	if current.Release > 0 {
		action = "update"
	}
	if current.Digest == next.Digest {
		action = "unchanged"
	}
	plan := &UpdatePlan{Action: action, PreviousRelease: current.Release, ReleaseFloor: floor, Kernel: next}
	if current.Digest != "" {
		if old, err := s.generation(kind, current.Digest, keys); err == nil {
			plan.PreviousVersion = old.Version
		} else {
			plan.PreviousError = err.Error()
		}
	}
	return plan, nil
}
