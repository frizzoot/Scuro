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

	// Readers only load *.pub. Link the completed inode into place without
	// replacing anything, even if another enrollment won the race.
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
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	dest := filepath.Join(dir, file)
	if err := os.Link(tmp.Name(), dest); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("cannot install %s: %w", dest, os.ErrExist)
		}
		return err
	}
	linked = true
	// Persist both directory changes. The grant is already visible even
	// if cleanup or the directory sync fails.
	if err := errors.Join(os.Remove(tmp.Name()), d.Sync()); err != nil {
		return fmt.Errorf("installed %s but could not finalize the key directory: %w", dest, err)
	}
	return nil
}
