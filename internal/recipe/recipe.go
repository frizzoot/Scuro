// Package recipe keeps the recipe of each image that this account built with
// the isolated builder, so that the same image can be built again later: with
// another kernel, another guest agent or newer packages, and nothing else.
//
// A record belongs to one signed manifest. It is written just before that
// manifest is published, and it counts only while the host has exactly this
// build of the image. So a build that failed or that another build replaced
// leaves no history, and nothing needs repair after an interruption.
package recipe

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"scuro/internal/imagebuild"
	"scuro/internal/imagesig"
	"scuro/internal/strictjson"
)

// Version is the format of a record.
const Version = 1

// maxFile bounds a record file. The spec in it has at most 64 KiB.
const maxFile = 256 << 10

// Record says how one build of an image was made. It has no paths of this
// host, no credentials and no output of the build.
type Record struct {
	Version   int    `json:"version"`
	Image     string `json:"image"`
	Release   uint64 `json:"release"`
	Manifest  string `json:"manifest"`  // digest of the signed manifest
	Publisher string `json:"publisher"` // ID of the key that signed it
	Origin    Origin `json:"origin"`
	Inputs    Inputs `json:"inputs"`
	Result    Result `json:"result"`
}

// Origin is what the person chose.
type Origin struct {
	// Recipe is the name of a recipe of Scuro. Without it, the build file is
	// the person's own.
	Recipe string `json:"recipe,omitempty"`
	// SHA256 is the digest of the build file, if there was one.
	SHA256 string `json:"sha256,omitempty"`
	// Options are the options of scuro build that changed it.
	Options []string `json:"options,omitempty"`
}

// Custom reports whether the person chose more than a recipe of Scuro.
func (o Origin) Custom() bool { return o.Recipe == "" || len(o.Options) > 0 }

// Where the package archive date of a build came from.
const (
	FromScuro  = "scuro" // the default of that version of Scuro
	FromSpec   = "spec"
	FromOption = "option"
)

// Inputs are all values that the builder used. Spec is complete: nothing is
// added to it when the image is built again.
type Inputs struct {
	Spec            imagebuild.Spec `json:"spec"`
	SnapshotFrom    string          `json:"snapshot_from"`
	Sources         []string        `json:"sources"`           // package archives
	SourceDateEpoch int64           `json:"source_date_epoch"` // time of the files
	WorkloadSHA256  string          `json:"workload_sha256"`
	Compression     string          `json:"compression"` // the one that was asked for
}

// Result is what the manifest says about the build.
type Result struct {
	Scuro           string `json:"scuro"` // version that made the build
	Architecture    string `json:"architecture"`
	KernelVersion   string `json:"kernel_version"`
	KernelSHA256    string `json:"kernel_sha256"`
	AgentSHA256     string `json:"agent_sha256"`
	InventorySHA256 string `json:"inventory_sha256"`
	Compression     string `json:"compression"`
}

// file is a record with the signature of the key that signed the image. It
// shows that the record is the one of the build, and that nothing changed it.
type file struct {
	Version   int             `json:"version"`
	Record    json.RawMessage `json:"record"`
	Signature string          `json:"signature"`
}

func (r *Record) check() error {
	switch {
	case !imagebuild.ValidName(r.Image) || r.Inputs.Spec.Name != r.Image:
		return errors.New("the image name is not valid")
	case !digest(r.Manifest) || r.Publisher == "":
		return errors.New("the build is not named")
	case r.Inputs.Spec.Release == "" || r.Inputs.Spec.Snapshot == "" || len(r.Inputs.Spec.Packages) == 0:
		return errors.New("the inputs are not complete")
	}
	return r.Inputs.Spec.Validate()
}

func digest(s string) bool {
	hex, ok := strings.CutPrefix(s, "sha256:")
	return ok && len(hex) == 64 && strings.Trim(hex, "0123456789abcdef") == ""
}

// Store is the private directory with the records of an account.
type Store struct{ Dir string }

// path names the record of one build. The name only finds it: the content
// says what it is for.
func (s Store) path(image, manifest string) string {
	return filepath.Join(s.Dir, image+"@"+strings.TrimPrefix(manifest, "sha256:")[:16]+".json")
}

// Staged is the record of a build that is about to be published. Until Finish,
// no other build of the image by this account can publish.
type Staged struct {
	s               Store
	image, manifest string
	unlock          func()
}

// Stage writes the record of a build, signed with the key of its image.
func (s Store) Stage(r Record, key *imagesig.PrivateKey) (*Staged, error) {
	if !imagebuild.ValidName(r.Image) {
		return nil, fmt.Errorf("invalid image name %q", r.Image)
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, err
	}
	unlock, err := s.lock(r.Image)
	if err != nil {
		return nil, err
	}
	if err := s.write(r, key); err != nil {
		unlock()
		return nil, err
	}
	return &Staged{s, r.Image, r.Manifest, unlock}, nil
}

// Finish keeps the record if installed, the manifest that the host has now, is
// the one of this build, and removes the records of older builds. If another
// build is there, this record goes. An empty installed means that this is not
// known: all records stay, and the next build tidies up.
func (b *Staged) Finish(installed string) error {
	defer b.unlock()
	if installed == "" {
		return nil
	}
	mine := b.s.path(b.image, b.manifest)
	_, err := b.s.remove(b.image, func(path string) bool { return (path == mine) != (installed == b.manifest) })
	return err
}

func (s Store) write(r Record, key *imagesig.PrivateKey) error {
	r.Version, r.Publisher = Version, key.Public().ID
	if err := r.check(); err != nil {
		return err
	}
	body, err := json.Marshal(r)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(file{Version, body, string(imagesig.SignRecipe(key, r.Image, body))}, "", "  ")
	if err != nil {
		return err
	}
	if len(data) >= maxFile {
		return errors.New("the recipe is too large")
	}
	tmp, err := os.CreateTemp(s.Dir, ".recipe-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(append(data, '\n'))
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), s.path(r.Image, r.Manifest)); err != nil {
		return err
	}
	return s.sync()
}

// Found is a record with what is known about it.
type Found struct {
	Record
	// Installed: it is for the build that the host has now.
	Installed bool
	// Verified: the key that signed the build signed this record too, and the
	// host trusts that key for the image.
	Verified bool
	path     string
}

// Find returns the record of the build with this manifest or, without one, the
// record of the latest other build of the image. It gives nil without a record.
// It changes nothing. A record that cannot be read is an error only if it can
// be the one of this build.
func (s Store) Find(image, manifest string, keys []imagesig.PublicKey) (*Found, error) {
	all, err := s.list(image)
	if err != nil {
		return nil, err
	}
	var best *Found
	for _, path := range all {
		r, body, sig, err := read(path)
		if err != nil || r.Image != image || path != s.path(image, r.Manifest) {
			if digest(manifest) && path == s.path(image, manifest) {
				if err == nil {
					err = errors.New("it is for another build")
				}
				return nil, fmt.Errorf("cannot use the recipe in %s: %w", path, err)
			}
			continue
		}
		f := &Found{Record: *r, Installed: r.Manifest == manifest, path: path}
		signer, err := imagesig.VerifyRecipe(keys, image, body, sig)
		f.Verified = err == nil && signer == r.Publisher
		if best == nil || f.Installed || !best.Installed && f.Release > best.Release {
			best = f
		}
	}
	return best, nil
}

func read(path string) (r *Record, body, sig []byte, err error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, nil, nil, errors.Join(errors.New("it is not a regular file"), err)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, nil, nil, err
	}
	if len(data) > maxFile {
		return nil, nil, nil, errors.New("it is too large")
	}
	var w file
	if err := strictjson.StoredVersion(data, &w, "version", Version); err != nil {
		return nil, nil, nil, err
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, w.Record); err != nil {
		return nil, nil, nil, err
	}
	r = new(Record)
	if err := strictjson.Stored(compact.Bytes(), r); err != nil {
		return nil, nil, nil, err
	}
	if err := r.check(); err != nil {
		return nil, nil, nil, err
	}
	return r, compact.Bytes(), []byte(w.Signature), nil
}

// Forget removes all records of the image and returns their number.
func (s Store) Forget(image string) (int, error) {
	if all, err := s.list(image); err != nil || len(all) == 0 {
		return 0, err
	}
	unlock, err := s.lock(image)
	if err != nil {
		return 0, err
	}
	defer unlock()
	return s.remove(image, func(string) bool { return true })
}

func (s Store) remove(image string, drop func(path string) bool) (int, error) {
	all, err := s.list(image)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, path := range all {
		if !drop(path) {
			continue
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return n, err
		}
		n++
	}
	return n, s.sync()
}

// SignAgain gives every record that old signed a signature of next, and returns
// their number.
func (s Store) SignAgain(old imagesig.PublicKey, next *imagesig.PrivateKey) (int, error) {
	if err := s.check(); errors.Is(err, os.ErrNotExist) {
		return 0, nil
	} else if err != nil {
		return 0, err
	}
	all, err := filepath.Glob(filepath.Join(s.Dir, "*@*.json"))
	if err != nil {
		return 0, err
	}
	old.Scope, old.VolumeOnly = nil, false
	n := 0
	var problems []error
	for _, path := range all {
		signed, err := s.signAgain(path, old, next)
		if signed {
			n++
		}
		problems = append(problems, err)
	}
	return n, errors.Join(problems...)
}

// signAgain reports whether the record in path got the new signature. A build of
// the image can be replacing it, and Forget can be removing it.
func (s Store) signAgain(path string, old imagesig.PublicKey, next *imagesig.PrivateKey) (bool, error) {
	image, _, _ := strings.Cut(filepath.Base(path), "@")
	if !imagebuild.ValidName(image) {
		return false, nil
	}
	unlock, err := s.lock(image)
	if err != nil {
		return false, err
	}
	defer unlock()
	r, body, sig, err := read(path)
	if err != nil || r.Publisher != old.ID || path != s.path(image, r.Manifest) {
		return false, nil
	}
	if _, err := imagesig.VerifyRecipe([]imagesig.PublicKey{old}, image, body, sig); err != nil || r.Image != image {
		return false, nil
	}
	err = s.write(*r, next)
	return err == nil, err
}

// list returns the record files of an image.
func (s Store) list(image string) ([]string, error) {
	if !imagebuild.ValidName(image) {
		return nil, fmt.Errorf("invalid image name %q", image)
	}
	if err := s.check(); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	return filepath.Glob(filepath.Join(s.Dir, image+"@*.json"))
}

// check refuses a directory that other accounts can change.
func (s Store) check() error {
	st, err := os.Lstat(s.Dir)
	if err != nil {
		return err
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !st.IsDir() || st.Mode().Perm()&0o077 != 0 || !ok || int(owner.Uid) != os.Geteuid() {
		return fmt.Errorf("%s must be a directory that only its owner can use (mode 0700)", s.Dir)
	}
	return nil
}

// lock lets one change of the records of an image run at a time.
func (s Store) lock(image string) (func(), error) {
	if err := s.check(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(s.Dir, "."+image+".lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

func (s Store) sync() error {
	d, err := os.Open(s.Dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
