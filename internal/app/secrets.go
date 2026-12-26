package app

import (
	"io"
	"os"
)

// Completed requests must not carry credential payloads back into UI results.
// Strings and transport buffers are ordinary Go memory, not an erasure promise.
func (a *DashAction) DiscardSecretValue() {
	a.Req.Credential = nil
}

// SecretInput is where `scuro secret set` reads the value from; tests change it.
var SecretInput io.Reader = os.Stdin

// SecretProtectionLabel is how a secret's storage is named in every listing.
func SecretProtectionLabel(sealed, locked bool) string {
	switch {
	case locked:
		return "Locked"
	case sealed:
		return "Encrypted"
	}
	return "Not encrypted"
}
