package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// Hash names the policy as the router holds it: "sha256:" and the hex SHA-256
// of its canonical JSON (the validated struct, defaults applied, in field
// order). The same rules always give the same hash, whatever the spacing or
// key order of the file they came from. It is the first step toward proving a
// VM's rules to a third party; on its own it is a name, not a signature.
func (p *Policy) Hash() string {
	b, err := json.Marshal(p)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}
