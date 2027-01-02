package daemon

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/strictjson"
	"scuro/internal/vaultbackup"
)

// DefaultStateDir is where the daemon keeps saved VMs. The scuro.service unit
// creates it (StateDirectory=scuro-daemon), owned by the scuro user, 0700.
const DefaultStateDir = "/var/lib/scuro-daemon"

// SavedVM is what the daemon keeps of a VM so it can be started again by
// name: its policy and image, and who owns it. Never memory, disks or keys:
// guests are ephemeral, so a start is always a fresh boot from the signed
// image, with new scratch and channel keys.
type SavedVM struct {
	// Instance identifies the last boot, including after a clean stop.
	Instance string `json:"instance,omitempty"`
	// Name is the hostname: it never changes for the life of the definition.
	// Label is what people read; "" shows the hostname.
	Name   string `json:"name"`
	Label  string `json:"label,omitempty"`
	Image  string `json:"image"`
	Policy string `json:"policy"` // the policy document, as text
	Owner  int    `json:"owner"`  // host uid
	Saved  int64  `json:"saved"`  // Unix seconds
	// Forget: drop this entry when the VM stops (create -forget-on-stop).
	Forget bool `json:"forget,omitempty"`
	// KeepMinRelease: this VM did not raise the oldest release of its image
	// that may start (the VM of an image build). It starts only once, because
	// each later start would be a normal one. See startsAgain.
	KeepMinRelease bool `json:"keep_min_release,omitempty"`
	// LoginKeys are the owner's public keys from the first start, for a
	// machine whose root is its vault (see proto.Login).
	LoginKeys []string `json:"login_keys,omitempty"`
	// Definition identifies this definition for its whole life: a new one
	// gets a new random value, so a VM removed and created again with the
	// same hostname, even with the same settings, has a different one. A
	// start or a removal that names it acts only on this definition.
	Definition string `json:"definition,omitempty"`

	// vaultOnly: nothing is saved. It stands for a kept or restored vault
	// during its upgrade.
	vaultOnly bool
}

// newDefinition is a fresh definition identity.
func newDefinition() string { return rand.Text() }

// check validates a saved VM the same way a start would.
func (v *SavedVM) check() error {
	// First what a newer version of Scuro wrote: it can differ in the rest too.
	p, err := policy.ParseStored([]byte(v.Policy))
	if strictjson.IsNewer(err) {
		return err
	}
	if !policy.ValidName(v.Name) {
		return fmt.Errorf("bad name %q", v.Name)
	}
	if v.Label != "" {
		if err := policy.CheckLabel(v.Label); err != nil {
			return fmt.Errorf("bad label: %w", err)
		}
	}
	if !helperipc.ValidImageName(v.Image) {
		return fmt.Errorf("bad image name %q", v.Image)
	}
	if v.Owner < 0 {
		return fmt.Errorf("bad owner %d", v.Owner)
	}
	if err != nil {
		return err
	}
	if p.Name != v.Name {
		return fmt.Errorf("policy is named %q, not %q", p.Name, v.Name)
	}
	return nil
}

// DisplayLabel is the label people see: the stored label, or the hostname.
func (v SavedVM) DisplayLabel() string {
	if v.Label == "" {
		return v.Name
	}
	return v.Label
}

// Saved is the set of saved VMs. With a directory, each one is a NAME.json
// file there (0600) and survives daemon restarts; without one it lives only
// in memory.
type Saved struct {
	dir      string
	log      *slog.Logger
	mu       sync.Mutex
	m        map[string]SavedVM
	previous map[string]previousBoot
	// unreadable holds the definitions that did not load, by name. Their
	// files stay, and their names stay taken until they are removed.
	unreadable map[string]unreadableVM
}

// unreadableVM is a saved definition that did not check out on load.
type unreadableVM struct {
	reason string
	newer  bool // a newer version of Scuro wrote it
	owner  int  // -1 when the file does not say
}

// message says why the definition of name cannot be used and what helps.
func (u unreadableVM) message(name string) string {
	if u.newer {
		return fmt.Sprintf("the saved definition of %s cannot be used: %s. Update Scuro to use it, or choose another name for a new VM", name, u.reason)
	}
	return fmt.Sprintf("the saved definition of %s cannot be read (%s). Its owner can remove it with scuro rm @%s, or choose another name", name, u.reason, name)
}

// alreadySaved is all that a user learns of the saved VM of another user that
// has the name.
func alreadySaved(name string) string {
	return "there is already a saved VM with the hostname " + name
}

type previousBoot struct {
	Fingerprint [sha256.Size]byte
	VM          SavedVM
}

func bootFingerprint(boot *vaultbackup.Boot) [sha256.Size]byte {
	return sha256.Sum256([]byte(boot.Image + "\n" + boot.ManifestDigest + "\n" + boot.Cmdline))
}

// previousPolicy is usable only for this VM's exact current vault record.
// It is kept in its own file beside NAME.json.
func (s *Saved) previousPolicy(v SavedVM, boot *vaultbackup.Boot) (SavedVM, bool, error) {
	if boot == nil {
		return SavedVM{}, false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.previous[v.Name]
	if s.dir != "" {
		f, err := os.OpenFile(filepath.Join(s.dir, v.Name+".previous"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if errors.Is(err, os.ErrNotExist) {
			return SavedVM{}, false, nil
		}
		if err != nil {
			return SavedVM{}, false, err
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, helperipc.MaxFrame))
		if err != nil {
			return SavedVM{}, false, err
		}
		if err := strictjson.Stored(data, &old); err != nil {
			return SavedVM{}, false, err
		}
		ok = true
	}
	if !ok || old.Fingerprint != bootFingerprint(boot) {
		return SavedVM{}, false, nil
	}
	if old.VM.Name != v.Name || old.VM.Owner != v.Owner || old.VM.Image != v.Image {
		return SavedVM{}, false, errors.New("the retained policy belongs to a different VM")
	}
	return old.VM, true, old.VM.check()
}

func (s *Saved) savePreviousPolicy(v SavedVM, boot *vaultbackup.Boot) error {
	if boot == nil {
		return errors.New("the original vault boot was not recorded")
	}
	old := previousBoot{Fingerprint: bootFingerprint(boot), VM: v}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dir != "" {
		return writeSavedFile(s.dir, v.Name+".previous", old)
	}
	if s.previous == nil {
		s.previous = make(map[string]previousBoot)
	}
	s.previous[v.Name] = old
	return nil
}

// OpenSaved loads the saved VMs in dir, or starts an empty in-memory set when
// dir is "". The directory must belong to this user and not be writable by
// anyone else. A file that does not check out is skipped and logged.
func OpenSaved(dir string, log *slog.Logger) (*Saved, error) {
	s := &Saved{dir: dir, log: log, m: map[string]SavedVM{}}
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
	if !fi.IsDir() || !ok || int(st.Uid) != os.Geteuid() || fi.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("saved VMs: %s must be a directory owned by uid %d and writable only by it", dir, os.Geteuid())
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	// Earlier versions renamed a VM by moving its definition, with a
	// journal. Finish one that was interrupted. A rename now changes only
	// the label, in place.
	recovered := false
	for _, entry := range ents {
		old, pending := strings.CutSuffix(entry.Name(), ".rename")
		if !pending {
			continue
		}
		target, err := readSaved(filepath.Join(dir, entry.Name()))
		if err != nil || !policy.ValidName(old) || target.Name == old {
			return nil, fmt.Errorf("cannot read saved VM rename %s: %v", entry.Name(), err)
		}
		if err := s.finishJournaledRename(old, *target); err != nil {
			return nil, fmt.Errorf("could not finish saved VM rename %s to %s: %w", old, target.Name, err)
		}
		recovered = true
	}
	if recovered {
		ents, err = os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
	}
	for _, e := range ents {
		name, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !e.Type().IsRegular() {
			continue
		}
		v, err := readSaved(filepath.Join(dir, e.Name()))
		if err == nil && v.Name != name {
			err = fmt.Errorf("file is for %q", v.Name)
		}
		if err != nil {
			log.Warn("skipping a saved VM that does not check out", "file", e.Name(), "err", err)
			if policy.ValidName(name) {
				if s.unreadable == nil {
					s.unreadable = map[string]unreadableVM{}
				}
				s.unreadable[name] = unreadableVM{reason: err.Error(), newer: strictjson.IsNewer(err), owner: savedOwner(filepath.Join(dir, e.Name()))}
			}
			continue
		}
		if v.Definition == "" {
			// A definition saved before identities: give it one now.
			v.Definition = newDefinition()
			if err := writeSavedFile(dir, name+".json", v); err != nil {
				log.Warn("could not record the identity of a saved VM", "name", name, "err", err)
			}
		}
		s.m[name] = *v
	}
	return s, nil
}

// savedOwner reads only the owner of a definition that does not check out,
// so its owner can still remove it. It is -1 when the file does not say.
func savedOwner(path string) int {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return -1
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return -1
	}
	var v struct {
		Owner *int `json:"owner"`
	}
	if json.NewDecoder(io.LimitReader(f, helperipc.MaxFrame)).Decode(&v) != nil || v.Owner == nil || *v.Owner < 0 {
		return -1
	}
	return *v.Owner
}

// Unreadable returns the saved definition called name when it did not load.
func (s *Saved) Unreadable(name string) (unreadableVM, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.unreadable[name]
	return u, ok
}

// mayRead reports whether uid may learn why the definition u did not load: its
// owner and root.
func (d *Daemon) mayRead(uid int, u unreadableVM) bool {
	return d.NoOwners || uid == 0 || uid == u.owner
}

// unreadFor lists the definitions of uid that did not load. Root also gets
// the ones without a known owner.
func (d *Daemon) unreadFor(uid int) []helperipc.Unread {
	s := d.saved()
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []helperipc.Unread
	for name, u := range s.unreadable {
		if d.mayRead(uid, u) {
			out = append(out, helperipc.Unread{Name: name, Problem: u.message(name)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// notSaved is the error for a VM that is not in the list of saved VMs. Its
// owner also learns of a definition that did not load. then ends the sentence.
func (d *Daemon) notSaved(uid int, name, then string) error {
	if u, ok := d.saved().Unreadable(name); ok && d.mayRead(uid, u) {
		return errors.New(u.message(name))
	}
	return fmt.Errorf("%s is not a saved VM%s", name, then)
}

func readSaved(path string) (*SavedVM, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, helperipc.MaxFrame+1))
	if err != nil {
		return nil, err
	}
	if len(data) > helperipc.MaxFrame {
		return nil, errors.New("file too large")
	}
	var v SavedVM
	if err := strictjson.Stored(data, &v); err != nil {
		return nil, err
	}
	if err := v.check(); err != nil {
		return nil, err
	}
	return &v, nil
}

// Get returns the saved VM called name.
func (s *Saved) Get(name string) (SavedVM, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[name]
	return v, ok
}

// List returns every saved VM, by name.
func (s *Saved) List() []SavedVM {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]SavedVM, 0, len(s.m))
	for _, v := range s.m {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Put saves v, replacing any entry with its name. An entry of the same
// owner keeps its label: only SetLabel changes the label of a saved VM, so
// a start, an apply or a recovery from an older copy never undoes an edit.
func (s *Saved) Put(v SavedVM) error {
	if v.Label == v.Name {
		v.Label = ""
	}
	if err := v.check(); err != nil {
		return err
	}
	if v.Saved == 0 {
		v.Saved = time.Now().Unix()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.m[v.Name]
	// The same definition keeps its identity through every change. A name that
	// is not saved now, or that another owner takes over, gets a new one.
	v.Definition = ""
	if ok && old.Owner == v.Owner {
		v.Label, v.Definition = old.Label, old.Definition
	}
	if v.Definition == "" {
		v.Definition = newDefinition()
	}
	return s.putLocked(v)
}

// SetLabel changes the label of the saved VM name and returns the label it
// had. Nothing else in the definition changes. A label equal to the
// hostname is stored as no label.
func (s *Saved) SetLabel(name, label string) (string, error) {
	if err := policy.CheckLabel(label); err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[name]
	if !ok {
		return "", fmt.Errorf("%s is not a saved VM", name)
	}
	old := v.DisplayLabel()
	if label == name {
		label = ""
	}
	if v.Label == label {
		return old, nil
	}
	v.Label = label
	return old, s.putLocked(v)
}

func (s *Saved) putLocked(v SavedVM) error {
	if _, ok := s.unreadable[v.Name]; ok {
		return errors.New(alreadySaved(v.Name))
	}
	if s.dir != "" {
		if err := writeSavedFile(s.dir, v.Name+".json", v); err != nil {
			return fmt.Errorf("saving %s: %w", v.Name, err)
		}
	}
	s.m[v.Name] = v
	return nil
}

func writeSavedFile(dir, file string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(append(data, '\n'))
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), filepath.Join(dir, file)); err != nil {
		return err
	}
	return syncSavedDir(dir)
}

func syncSavedDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// Delete forgets the saved VM called name. Forgetting one that is not saved
// is not an error.
func (s *Saved) Delete(name string) error {
	if !policy.ValidName(name) {
		return fmt.Errorf("bad name %q", name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dir != "" {
		if err := os.Remove(filepath.Join(s.dir, name+".previous")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Remove(filepath.Join(s.dir, name+".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	delete(s.m, name)
	delete(s.previous, name)
	delete(s.unreadable, name)
	return nil
}

// finishJournaledRename completes a rename journaled by an earlier version.
func (s *Saved) finishJournaledRename(old string, next SavedVM) error {
	// An existing destination is safe only if an earlier attempt already
	// wrote this exact definition.
	current, err := readSaved(filepath.Join(s.dir, next.Name+".json"))
	if err == nil && !reflect.DeepEqual(*current, next) {
		return fmt.Errorf("destination %s contains a different saved VM", next.Name)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, suffix := range []string{".previous", ".json"} {
		if err := os.Remove(filepath.Join(s.dir, old+suffix)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if current == nil {
		if err := writeSavedFile(s.dir, next.Name+".json", next); err != nil {
			return err
		}
	} else if err := syncSavedDir(s.dir); err != nil {
		return err
	}
	// The destination and deletion are already durable. If journal removal
	// is interrupted, replay recognizes the exact destination.
	return os.Remove(filepath.Join(s.dir, old+".rename"))
}

// renamePolicy returns the policy text with its name set to name, checked.
// Only the top-level "name" changes; every other field is kept as it was.
func renamePolicy(text, name string) (string, error) {
	out, err := policy.Rename([]byte(text), name)
	return string(out), err
}
