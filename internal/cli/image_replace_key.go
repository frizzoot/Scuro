package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"scuro/internal/app"
	"scuro/internal/helper"
	"scuro/internal/imagesig"
	"scuro/internal/recipe"
	"scuro/internal/term"
)

// nextKeyFile is the new private key until it takes the place of the old one.
// While it exists, a replacement has not finished, and the same command goes on
// with it.
const nextKeyFile = "image-signing.new.key"

// keyReplacer replaces the image signing key in dir. root runs the step that
// changes the stores of the host.
type keyReplacer struct {
	dir     string
	recipes recipe.Store // of the images that the user built
	stores  helper.KeyStores
	root    func(replacement []byte) error
	confirm func() error
}

func imageReplaceKey(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("image replace-key", flag.ContinueOnError)
	fs.Usage = flagUsage(fs, stderr)
	fs.SetOutput(stderr)
	old := fs.String("old", "", "ID of the key to replace (default: your signing key)")
	dry := fs.Bool("dry-run", false, "list what the old key signed, and change nothing")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprint(stderr, usageOf("image replace-key"))
		return 2
	}
	if os.Getuid() == 0 || os.Geteuid() != os.Getuid() {
		term.UIErr(stderr, "Run this command as your regular user, without sudo")
		return 1
	}
	recipes, err := recipeStore()
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	k := keyReplacer{dir: app.DefaultKeyDir(), recipes: recipes, stores: helper.HostKeyStores(),
		root: func(data []byte) error {
			program, err := installedHelper()
			if err != nil {
				return err
			}
			cmd := exec.Command("/usr/bin/sudo", program, "replace-key")
			cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(data), stdout, stderr
			if err := cmd.Run(); err != nil {
				return fmt.Errorf("the host still trusts the old key: %w", err)
			}
			return nil
		},
		confirm: func() error {
			if !canPrompt(stdout) {
				return errors.New("the replacement requires confirmation in a terminal. No changes")
			}
			if !confirmYes(stdin, stdout, "Sign all of these items with a new key? Continue only if you recognize each item") {
				return errors.New("replacement cancelled. Nothing was changed")
			}
			return nil
		}}
	if err := k.run(*old, *dry, stdout); err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	return 0
}

func (k keyReplacer) run(old string, dry bool, out io.Writer) error {
	if k.dir == "" {
		return errors.New("cannot find your Scuro key directory")
	}
	current, mine := k.current()
	next, err := k.next()
	if err != nil {
		return err
	}
	if next != nil {
		defer next.Destroy()
	}
	if old == "" {
		old = current.ID
	}
	if old == "" && next == nil {
		return k.noKey(out)
	}
	use, err := k.stores.Uses(old)
	if err != nil {
		return err
	}
	if !dry && (len(use.Grants) == 0 || next != nil && old == next.Public().ID) {
		if done, err := k.goOn(old, next, out); done || err != nil {
			return err
		}
	}
	if len(use.Grants) == 0 {
		return fmt.Errorf("this host does not trust the key %s, so there is nothing to replace", old)
	}
	if err := use.Replaceable(); err != nil {
		return err
	}
	writeKeyUse(out, old, use)
	if _, mine := k.ownKey(old); !mine {
		term.UIWarn(out, "The key directory has no copy of this key. Do not replace the key of another person, because this host would then refuse their next images")
	}
	if dry {
		term.UINote(out, "Nothing was installed.")
		return nil
	}
	if err := k.confirm(); err != nil {
		return err
	}

	if err := makeDir(k.dir); err != nil { // it can be lost together with the key
		return err
	}
	swap := true
	switch {
	case next != nil: // an interrupted replacement goes on with its key
	case mine && current.ID != old:
		if next, err = loadSigningKey(filepath.Join(k.dir, keyFile)); err != nil {
			return err
		}
		defer next.Destroy()
		swap = false
	default:
		if next, err = k.makeNext(); err != nil {
			return err
		}
		defer next.Destroy()
	}
	// Backups from before need the old public key, and the host drops it next.
	oldPub := use.Grants[0].Key
	oldPub.Scope, oldPub.VolumeOnly = nil, false
	if err := publishLocalKey(k.old(old, ".pub"), imagesig.MarshalPublic(oldPub), 0o644); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	// The host must not trust a new key that a power failure can take away.
	if err := syncDir(k.dir); err != nil {
		return err
	}
	r := helper.KeyReplacement{Old: old, New: imagesig.MarshalPublic(next.Public()), Signatures: map[string][]byte{}}
	for _, item := range use.Items {
		r.Signatures[item.ID()] = item.Sign(next)
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := k.root(data); err != nil {
		return err
	}
	k.signRecipes(oldPub, next, out)
	if swap {
		return k.finish(next.Public(), out)
	}
	k.report(next.Public(), out)
	return nil
}

// noKey lists the keys that this host trusts, for a user who has no file of the
// old one.
func (k keyReplacer) noKey(out io.Writer) error {
	grants, err := k.stores.Grants()
	if err != nil {
		return err
	}
	var rows [][2]string
	for _, g := range grants {
		if (helper.KeyUse{Grants: []helper.KeyGrant{g}}).Replaceable() == nil {
			rows = append(rows, [2]string{"Key", g.Key.ID}, trustedIn(g))
		}
	}
	term.UIRows(out, rows...)
	return errors.New("no signing key in " + k.dir + ". Run the command again with -old and the ID of the old key")
}

// makeDir makes dir and its missing parents, so that they survive a power
// failure.
func makeDir(dir string) error {
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	parent := filepath.Dir(dir)
	if err := makeDir(parent); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return syncDir(parent)
}

// goOn ends a replacement that stopped after the host got the new key. Only files
// of the user are left then. It reports whether there was such a replacement.
func (k keyReplacer) goOn(old string, next *imagesig.PrivateKey, out io.Writer) (bool, error) {
	key := next
	if key == nil { // the new key was already in its place
		own, err := loadSigningKey(filepath.Join(k.dir, keyFile))
		if err != nil {
			return false, nil
		}
		defer own.Destroy()
		key = own
	}
	use, err := k.stores.Uses(key.Public().ID)
	if err != nil || len(use.Grants) == 0 {
		return false, err
	}
	signed := false
	if oldPub, known := k.ownKey(old); known && old != key.Public().ID {
		signed = k.signRecipes(oldPub, key, out)
	}
	if next != nil {
		return true, k.finish(next.Public(), out)
	}
	if signed {
		k.report(key.Public(), out)
	}
	return signed, nil
}

// signRecipes gives the saved recipes that old signed a signature of next, and
// reports whether there were any. They only help to build the images again, so a
// problem does not stop the replacement.
func (k keyReplacer) signRecipes(old imagesig.PublicKey, next *imagesig.PrivateKey, out io.Writer) bool {
	n, err := k.recipes.SignAgain(old, next)
	if err != nil {
		term.UIWarn(out, "Some saved recipes still have the signature of the old key: %s", term.ErrText(err))
		term.UINote(out, "To sign them with the new key: scuro image replace-key -old %s", old.ID)
	}
	return n > 0 || err != nil
}

// current is the public key of the user, and whether its private key is there.
func (k keyReplacer) current() (key imagesig.PublicKey, private bool) {
	if priv, err := loadSigningKey(filepath.Join(k.dir, keyFile)); err == nil {
		defer priv.Destroy()
		return priv.Public(), true
	}
	key, err := imagesig.ReadPublicFile(filepath.Join(k.dir, pubFile))
	if err != nil {
		return imagesig.PublicKey{}, false
	}
	return key, false
}

// ownKey is the public key with this ID, if the user has or had its pair.
func (k keyReplacer) ownKey(id string) (imagesig.PublicKey, bool) {
	if key, _ := k.current(); key.ID == id {
		return key, true
	}
	replaced, _ := filepath.Glob(filepath.Join(k.dir, "image-signing.old-*.pub"))
	for _, file := range replaced {
		if key, err := imagesig.ReadPublicFile(file); err == nil && key.ID == id {
			return key, true
		}
	}
	return imagesig.PublicKey{}, false
}

// next is the new key of an interrupted replacement, or nil.
func (k keyReplacer) next() (*imagesig.PrivateKey, error) {
	path := filepath.Join(k.dir, nextKeyFile)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return loadSigningKey(path)
}

func (k keyReplacer) makeNext() (*imagesig.PrivateKey, error) {
	_, private, err := imagesig.Generate()
	if err != nil {
		return nil, err
	}
	defer clear(private)
	if err := publishLocalKey(filepath.Join(k.dir, nextKeyFile), private, 0o600); err != nil {
		return nil, err
	}
	return k.next()
}

// old is where a file of a replaced key stays.
func (k keyReplacer) old(id, ext string) string {
	return filepath.Join(k.dir, "image-signing.old-"+id[:16]+ext)
}

// finish puts the new key in the place of the old one. The new private key
// moves last, so the same command can go on after an interruption.
func (k keyReplacer) finish(next imagesig.PublicKey, out io.Writer) error {
	pub, private := filepath.Join(k.dir, pubFile), filepath.Join(k.dir, keyFile)
	// The public file can be the only trace of a key that the host never trusted.
	if key, err := imagesig.ReadPublicFile(pub); err == nil && key.ID != next.ID {
		if err := os.Rename(pub, k.old(key.ID, ".pub")); err != nil {
			return err
		}
	}
	if priv, err := loadSigningKey(private); err == nil {
		id := priv.Public().ID
		priv.Destroy()
		if err := os.Rename(private, k.old(id, ".key")); err != nil {
			return err
		}
	} else if _, serr := os.Lstat(private); serr == nil {
		return fmt.Errorf("cannot read %s: %w. Move it to another directory, and run the command again", private, err)
	}
	os.Remove(pub)
	if err := publishLocalKey(pub, imagesig.MarshalPublic(next), 0o644); err != nil {
		return err
	}
	if err := errors.Join(os.Rename(filepath.Join(k.dir, nextKeyFile), private), syncDir(k.dir)); err != nil {
		return err
	}
	k.report(next, out)
	return nil
}

func (k keyReplacer) report(next imagesig.PublicKey, out io.Writer) {
	term.UIOK(out, "Replaced the image signing key")
	term.UIRows(out, [2]string{"Key", next.ID}, [2]string{"Private Key", filepath.Join(k.dir, keyFile)}, [2]string{"Old Key Files", filepath.Join(k.dir, "image-signing.old-*")})
	term.UINote(out, "Back up the new private key on another computer. Vault backups from before the replacement still need the old public key.")
}

// trustedIn is the row for a file that trusts a key.
func trustedIn(g helper.KeyGrant) [2]string {
	names := "all names"
	if len(g.Key.Scope) > 0 {
		names = strings.Join(g.Key.Scope, " ")
	}
	if g.Key.VolumeOnly {
		names += ", volumes only"
	}
	return [2]string{"Trusted In", g.File + " (" + names + ")"}
}

// writeKeyUse lists what a key signed on this host.
func writeKeyUse(out io.Writer, id string, use helper.KeyUse) {
	rows := [][2]string{{"Old Key", id}}
	for _, g := range use.Grants {
		rows = append(rows, trustedIn(g))
	}
	for _, kind := range [][2]string{{helper.SignedImage, "Images"}, {helper.SignedBuild, "Builds for Vaults"}, {helper.SignedVolume, "Volumes"}} {
		var names []string
		for _, i := range use.Items {
			if i.Kind != kind[0] {
				continue
			}
			name := i.Name
			if i.Release != 0 {
				name += fmt.Sprintf(" release %d", i.Release)
			}
			// After a crash of the host, the same build can be there twice.
			if !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
		if len(names) > 0 {
			rows = append(rows, [2]string{kind[1], strings.Join(names, ", ")})
		}
	}
	term.UIRows(out, rows...)
	for _, dir := range use.Unusable {
		term.UIWarn(out, "The signature in %s is already invalid. Scuro does not replace it", dir)
	}
	term.UINote(out, "Only the signatures change. The images, their release numbers and the vaults do not change.")
}
