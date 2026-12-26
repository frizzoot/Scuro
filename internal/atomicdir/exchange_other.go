//go:build !linux || !amd64

package atomicdir

import "errors"

func Exchange(a, b string) error {
	return errors.New("atomic directory exchange currently requires linux/amd64")
}

// RenameNoReplace is not available here; callers use their own fallback.
func RenameNoReplace(a, b string) error {
	return errors.ErrUnsupported
}
