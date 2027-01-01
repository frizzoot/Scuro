package helper

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
	"scuro/internal/trust"
)

var localAccount = regexp.MustCompile("^[A-Za-z0-9_][A-Za-z0-9_.-]*$")

// LocalKeyFile maps the invoking account to a single file in the host store.
func LocalKeyFile(account string) (string, error) {
	if !localAccount.MatchString(account) || account == "root" {
		return "", errors.New("use a regular local account to enroll an image key")
	}
	return "local-" + account + ".pub", nil
}

// ScopedImageKey is the complete file shown for review and sent to sudo.
// A prefix ending in '*' can only be covered by an equal or wider prefix.
func ScopedImageKey(key imagesig.PublicKey, scopes []string) ([]byte, error) {
	if key.VolumeOnly {
		return nil, errors.New("cannot enroll a volume-only public key for images")
	}
	if err := ValidateLocalScopes(scopes); err != nil {
		return nil, err
	}
	for _, s := range scopes {
		if !key.Allows(s) {
			return nil, fmt.Errorf("scope %q exceeds the public key's scope", s)
		}
	}
	data := fmt.Appendf(imagesig.MarshalPublic(key), "scope %s\n", strings.Join(scopes, " "))
	if len(data) > imagesig.MaxKeyFile {
		return nil, errors.New("too many image scopes")
	}
	return data, nil
}

// ValidateLocalScopes rejects ambiguous grants before reading a user's keys.
func ValidateLocalScopes(scopes []string) error {
	if len(scopes) == 0 {
		return errors.New("give at least one -scope, for example -scope workbench")
	}
	seen := make(map[string]bool)
	for _, s := range scopes {
		if imagesig.ValidScope(s) != nil || !helperipc.ValidImageName(strings.TrimSuffix(s, "*")) || seen[s] {
			return fmt.Errorf("invalid or repeated image scope %q", s)
		}
		seen[s] = true
	}
	return nil
}

// WidensGrant reports whether the grant to may replace from in the host store:
// the same key for images, still trusted for each name that it has now.
func WidensGrant(from, to imagesig.PublicKey) bool {
	if from.ID != to.ID || from.VolumeOnly || to.VolumeOnly || len(from.Scope) == 0 {
		return false
	}
	for _, s := range from.Scope {
		if !to.Allows(s) {
			return false
		}
	}
	return true
}

// InstallLocalKey is a one-shot sudo operation. It never opens a path in
// the caller's home directory or accepts a destination from the caller.
func InstallLocalKey(account string, in io.Reader) error {
	file, err := LocalKeyFile(account)
	if err != nil {
		return err
	}
	dir := helperipc.DefaultImageKeysDir
	if err := trust.CheckDir(dir, 0); err != nil {
		return err
	}
	if _, err := ReadImageKeys(dir, true); err != nil {
		return err
	}
	return installLocalKey(dir, file, in)
}

func installLocalKey(dir, file string, in io.Reader) error {
	data, err := io.ReadAll(io.LimitReader(in, imagesig.MaxKeyFile+1))
	if err != nil || len(data) > imagesig.MaxKeyFile {
		return errors.New("cannot read a bounded public key")
	}
	key, err := imagesig.ParsePublic(data)
	if err != nil {
		return errors.New("invalid image public key")
	}
	expected, err := ScopedImageKey(key, key.Scope)
	if err != nil || !bytes.Equal(data, expected) {
		return errors.New("expected one public key and one explicit scope line")
	}

	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	// One enrollment at a time: the file that is checked is the file replaced.
	if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	// Readers only load *.pub. Link the completed inode into place. It replaces
	// only a grant of the same key for fewer names.
	tmp, err := os.CreateTemp(dir, ".enroll-*")
	if err != nil {
		return err
	}
	linked := false
	defer func() {
		if !linked {
			os.Remove(tmp.Name())
		}
	}()
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Chmod(0o644)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	dest := filepath.Join(dir, file)
	err = os.Link(tmp.Name(), dest)
	if errors.Is(err, os.ErrExist) {
		if fi, serr := os.Lstat(dest); serr != nil || !fi.Mode().IsRegular() {
			return fmt.Errorf("cannot install %s: %w", dest, os.ErrExist)
		}
		old, rerr := imagesig.ReadPublicFile(dest)
		if rerr != nil || !WidensGrant(old, key) {
			return fmt.Errorf("cannot install %s: %w", dest, os.ErrExist)
		}
		err = os.Rename(tmp.Name(), dest)
	}
	if err != nil {
		return err
	}
	linked = true
	// Persist both directory changes. The grant is already visible even
	// if cleanup or the directory sync fails.
	if err := errors.Join(ignoreMissing(os.Remove(tmp.Name())), d.Sync()); err != nil {
		return fmt.Errorf("installed %s but could not finalize the key directory: %w", dest, err)
	}
	return nil
}
