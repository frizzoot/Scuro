package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"scuro/internal/atomicdir"
	"scuro/internal/vaultbackup"
)

func WriteVaultKeys(dir string) (string, error) {
	if dir == "" {
		return "", errors.New("a new recovery-key directory is required")
	}
	dir = filepath.Clean(dir)
	parent := filepath.Dir(dir)
	stage, err := os.MkdirTemp(parent, ".scuro-recovery-")
	if err != nil {
		return "", err
	}
	defer func() {
		if stage != "" {
			os.RemoveAll(stage)
		}
	}()
	identity, recipient, fingerprint, err := vaultbackup.GenerateKeys()
	if err != nil {
		return "", err
	}
	defer clear(identity)
	for _, key := range []struct {
		name string
		data []byte
	}{{"identity.key", identity}, {"recipient.pub", []byte(recipient)}} {
		f, err := os.OpenFile(filepath.Join(stage, key.name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return "", err
		}
		_, err = f.Write(key.data)
		if err == nil {
			err = f.Sync()
		}
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return "", err
		}
	}
	staged, err := os.Open(stage)
	if err != nil {
		return "", err
	}
	err = staged.Sync()
	staged.Close()
	if err != nil {
		return "", err
	}
	d, err := os.Open(parent)
	if err != nil {
		return "", err
	}
	defer d.Close()
	if err := atomicdir.RenameNoReplace(stage, dir); err != nil {
		return "", fmt.Errorf("cannot publish recovery keys: %w", err)
	}
	stage = ""
	if err := d.Sync(); err != nil {
		return "", fmt.Errorf("recovery keys were saved to %s but their directory could not be synced: %w", dir, err)
	}
	return fingerprint, nil
}
