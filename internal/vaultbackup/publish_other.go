//go:build !linux || !amd64

package vaultbackup

import "errors"

func PublishDirectory(from, to string) error {
	return errors.New("vault recovery requires Linux/x86-64 atomic directory publication")
}
