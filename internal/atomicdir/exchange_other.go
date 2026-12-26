//go:build !linux || !(amd64 || arm64)

package atomicdir

import "errors"

// Exchange is not available here.
func Exchange(a, b string) error {
	return errors.ErrUnsupported
}

// RenameNoReplace is not available here; callers use their own fallback.
func RenameNoReplace(a, b string) error {
	return errors.ErrUnsupported
}
