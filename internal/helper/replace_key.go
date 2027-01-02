package helper

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"scuro/internal/helperipc"
	"scuro/internal/imagepublish"
	"scuro/internal/imagesig"
	"scuro/internal/imagework"
	"scuro/internal/strictjson"
	"scuro/internal/trust"
)

// Replacing a signing key.
//
// What a key signed starts only while the host trusts that key. So the new key
// is trusted first, then the same manifests get a signature of the new key, and
// the trust in the old key ends last. Manifests, release numbers and what the
// vaults need stay as they are. After an interruption both keys are trusted,
// and the same steps can run again.
//
// No image is published, kept, signed or removed meanwhile, and no VM starts
// (imagepublish.LockSigners).

// The kinds of what an image signing key signs.
const (
	SignedImage  = "image"
	SignedBuild  = "build" // an older build that is kept for a vault
	SignedVolume = "volume"
)

// SignedItem is an image, a kept build or a data volume that a key signed.
type SignedItem struct {
	Kind     string
	Name     string
	Release  uint64
	Dir      string // its directory
	Manifest []byte
}

// KeyUse is where a host trusts a key, and what starts only because of it.
type KeyUse struct {
	Grants []KeyGrant
	Items  []SignedItem
	// Unusable are directories that name the key as their signer, but do not pass
	// the check now. A new signature must not make them pass.
	Unusable []string
}

// Replaceable refuses the key of the Scuro releases. With another key in its
// file, the host would take images of that key for releases of Scuro, and
// refuse the real ones.
func (u KeyUse) Replaceable() error {
	for _, g := range u.Grants {
		if filepath.Base(g.File) == helperipc.ReleaseKeyFile {
			return fmt.Errorf("cannot replace %s. It is the key of the Scuro releases", g.Key.ID)
		}
	}
	return nil
}

// KeyGrant is a file in the host store that trusts a key.
type KeyGrant struct {
	File string
	Key  imagesig.PublicKey
}

// KeyStores are the directories of a host that a signing key matters for. Root is
// false only in tests.
type KeyStores struct {
	Keys, Images, Volumes string
	Root                  bool
}

// HostKeyStores are the directories of this host.
func HostKeyStores() KeyStores {
	return KeyStores{helperipc.DefaultImageKeysDir, helperipc.DefaultImagesDir, helperipc.DefaultVolumesDir, true}
}

// maxKeyReplacement bounds a KeyReplacement in JSON. Each signature takes
// about 6 KiB.
const maxKeyReplacement = 16 << 20

// KeyReplacement is what the owner of a new key hands to root: the public key,
// and its signature for each manifest that the old key signed.
type KeyReplacement struct {
	Old        string            `json:"old"`
	New        []byte            `json:"new"`        // a public key file
	Signatures map[string][]byte `json:"signatures"` // by SignedItem.ID
}

// ID names the item and the exact manifest in it.
func (i SignedItem) ID() string {
	return fmt.Sprintf("%s %s sha256:%x", i.Kind, i.Name, sha256.Sum256(i.Manifest))
}

// Sign makes the signature file of key for the item.
func (i SignedItem) Sign(key *imagesig.PrivateKey) []byte {
	if i.Kind == SignedVolume {
		return imagesig.SignVolume(key, i.Name, i.Manifest)
	}
	return imagesig.Sign(key, i.Name, i.Manifest)
}

func (i SignedItem) verify(keys []imagesig.PublicKey, sig []byte) error {
	var err error
	if i.Kind == SignedVolume {
		_, err = imagesig.VerifyVolume(keys, i.Name, i.Manifest, sig)
	} else {
		_, err = imagesig.Verify(keys, i.Name, i.Manifest, sig)
	}
	return err
}

// Grants are all files in the host store that trust a key.
func (s KeyStores) Grants() ([]KeyGrant, error) {
	if _, err := ReadImageKeys(s.Keys, s.Root); err != nil {
		return nil, err
	}
	files, err := filepath.Glob(filepath.Join(s.Keys, "*.pub"))
	if err != nil {
		return nil, err
	}
	var grants []KeyGrant
	for _, file := range files {
		key, err := imagesig.ReadPublicFile(file)
		if err != nil {
			return nil, err
		}
		grants = append(grants, KeyGrant{file, key})
	}
	return grants, nil
}

// Uses finds where the host trusts the key with this ID and what it signed.
func (s KeyStores) Uses(id string) (KeyUse, error) {
	var use KeyUse
	grants, err := s.Grants()
	if err != nil {
		return use, err
	}
	var keys []imagesig.PublicKey
	for _, g := range grants {
		if g.Key.ID == id {
			use.Grants, keys = append(use.Grants, g), append(keys, g.Key)
		}
	}
	images, err := folders(s.Images)
	if err != nil {
		return use, err
	}
	// The record of a kept build is only for root. Its name is one of these:
	// each image that was ever installed or kept has a lock (see nameBuilds).
	names := slices.Clone(images)
	locks, err := os.ReadDir(filepath.Join(s.Images, ".locks"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return use, err
	}
	for _, e := range locks {
		if helperipc.ValidImageName(e.Name()) && !slices.Contains(names, e.Name()) {
			names = append(names, e.Name())
		}
	}
	pins := filepath.Join(s.Images, ".pins")
	builds, err := folders(pins)
	if err != nil {
		return use, err
	}
	volumes, err := folders(s.Volumes)
	if err != nil {
		return use, err
	}
	for _, name := range images {
		use.add(id, keys, SignedImage, filepath.Join(s.Images, name), []string{name}, s.Root)
	}
	for _, dir := range builds {
		if strings.HasPrefix(dir, imagework.Pin) {
			use.add(id, keys, SignedBuild, filepath.Join(pins, dir), names, s.Root)
		}
	}
	for _, name := range volumes {
		use.add(id, keys, SignedVolume, filepath.Join(s.Volumes, name), []string{name}, s.Root)
	}
	return use, nil
}

// folders lists the directories in dir that do not start with a dot.
func folders(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			names = append(names, e.Name())
		}
	}
	return names, err
}

func (u *KeyUse) add(id string, keys []imagesig.PublicKey, kind, dir string, names []string, root bool) {
	sig, err := readOwned(filepath.Join(dir, "manifest.sig"), imagesig.MaxSignatureFile, root)
	if err != nil || imagesig.Signer(sig) != id {
		return
	}
	data, err := readOwned(filepath.Join(dir, "manifest.json"), 64<<10, root)
	if err == nil {
		for _, name := range names {
			item := SignedItem{Kind: kind, Name: name, Dir: dir, Manifest: data}
			if item.verify(keys, sig) == nil {
				var m struct {
					Release uint64 `json:"release"`
				}
				_ = json.Unmarshal(data, &m) // only shown
				item.Release = m.Release
				u.Items = append(u.Items, item)
				return
			}
		}
	}
	u.Unusable = append(u.Unusable, dir)
}

// ReplaceLocalKey is a one-shot sudo operation. It reads a KeyReplacement and
// takes no path from the caller.
func ReplaceLocalKey(in io.Reader) error {
	data, err := io.ReadAll(io.LimitReader(in, maxKeyReplacement+1))
	if err != nil || len(data) > maxKeyReplacement {
		return errors.New("the key replacement is too large or cannot be read")
	}
	var r KeyReplacement
	if err := strictjson.Unmarshal(data, &r); err != nil {
		return err
	}
	stores := HostKeyStores()
	if err := trust.CheckDir(stores.Keys, 0); err != nil {
		return err
	}
	return stores.Replace(r)
}

// Replace gives each item of the old key its signature of the new key, and
// trusts the new key in place of the old one. It changes nothing when one
// signature is missing or wrong.
func (s KeyStores) Replace(r KeyReplacement) error {
	next, err := imagesig.ParsePublic(r.New)
	if err != nil || !bytes.Equal(r.New, imagesig.MarshalPublic(next)) {
		return errors.New("the new public key is not valid")
	}
	if next.ID == r.Old {
		return errors.New("the new key is the old key")
	}
	lock, err := lockKeys(s.Keys)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := s.nameBuilds(); err != nil {
		return err
	}
	signers, err := imagepublish.LockSigners(s.Images, true, s.Root)
	if err != nil {
		return err
	}
	defer signers.Close()
	use, err := s.Uses(r.Old)
	if err != nil {
		return err
	}
	if len(use.Grants) == 0 {
		return fmt.Errorf("this host does not trust the key %s", r.Old)
	}
	if err := use.Replaceable(); err != nil {
		return err
	}
	var keys []imagesig.PublicKey
	for _, g := range use.Grants {
		key := next
		key.Scope, key.VolumeOnly = g.Key.Scope, g.Key.VolumeOnly
		keys = append(keys, key)
	}
	for _, item := range use.Items {
		if err := item.verify(keys, r.Signatures[item.ID()]); err != nil {
			return fmt.Errorf("the %s %s changed or was installed after the list was made. Nothing was changed. Run the command again", item.Kind, item.Name)
		}
	}

	// From here on both keys are trusted, until the last step.
	var added []string
	for i, g := range use.Grants {
		file := strings.TrimSuffix(g.File, ".pub") + "-" + next.ID[:16] + ".pub"
		if err := replaceFile(file, keyFile(keys[i])); err != nil {
			return err
		}
		added = append(added, file)
	}
	if err := lock.Sync(); err != nil {
		return err
	}
	for _, item := range use.Items {
		if err := replaceSignature(item, r.Signatures[item.ID()], s.Root); err != nil {
			return fmt.Errorf("cannot sign the %s %s with the new key: %w. This host still trusts both keys. Run the command again", item.Kind, item.Name, err)
		}
	}
	if err := s.endTrust(r.Old, use.Grants, added); err != nil {
		return err
	}
	return lock.Sync()
}

// endTrust puts each file of the new key in the place of the grant that it is
// made from, if nothing needs the old key any more. It looks again, because an
// imported disk and a data volume are installed without the lock of Replace.
func (s KeyStores) endTrust(old string, grants []KeyGrant, added []string) error {
	left, err := s.Uses(old)
	if err != nil {
		return fmt.Errorf("%w. This host still trusts both keys. Run the command again", err)
	}
	if len(left.Items) > 0 {
		return fmt.Errorf("the %s %s was installed with the old key during the replacement. This host still trusts both keys. Run the command again", left.Items[0].Kind, left.Items[0].Name)
	}
	for i, g := range grants {
		if err := os.Rename(added[i], g.File); err != nil {
			return fmt.Errorf("this host still trusts the old key in %s: %w. Run the command again", g.File, err)
		}
	}
	return nil
}

// nameBuilds makes the lock of each image that only a kept build is left of.
// Before alpha 5, a build from a backup came without one. Uses then cannot tell
// which image the signature of the build is for.
func (s KeyStores) nameBuilds() error {
	pins := filepath.Join(s.Images, ".pins")
	builds, err := folders(pins)
	if err != nil {
		return err
	}
	for _, dir := range builds {
		name := imagework.KeptImage(filepath.Join(pins, dir), s.Root)
		if name == "" {
			continue
		}
		lock, err := imagepublish.Lock(s.Images, name, false, s.Root)
		if err != nil {
			return err
		}
		lock.Close()
	}
	return nil
}

func replaceSignature(item SignedItem, sig []byte, root bool) error {
	data, err := readOwned(filepath.Join(item.Dir, "manifest.json"), 64<<10, root)
	if errors.Is(err, os.ErrNotExist) {
		return nil // removed meanwhile
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(data, item.Manifest) {
		return errors.New("it has changed")
	}
	if err := replaceFile(filepath.Join(item.Dir, "manifest.sig"), sig); err != nil {
		return err
	}
	return syncVaultDir(item.Dir)
}

// keyFile is the public key file of key with its limits.
func keyFile(key imagesig.PublicKey) []byte {
	data := imagesig.MarshalPublic(key)
	if len(key.Scope) > 0 {
		data = fmt.Appendf(data, "scope %s\n", strings.Join(key.Scope, " "))
	}
	if key.VolumeOnly {
		data = append(data, "usage volume\n"...)
	}
	return data
}

// lockKeys lets one change of the host store run at a time. Close gives the
// lock back.
func lockKeys(dir string) (*os.File, error) {
	d, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}
