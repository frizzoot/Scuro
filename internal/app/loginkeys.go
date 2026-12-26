package app

import (
	"os"
	"path/filepath"
	"strings"

	"scuro/internal/proto"
)

// sshPublicKeys are the public keys ssh tries by default, in its order.
var sshPublicKeys = []string{"id_ed25519.pub", "id_ecdsa.pub", "id_ed25519_sk.pub", "id_ecdsa_sk.pub", "id_rsa.pub"}

// LoginKeys reads the user's own ssh public keys, with the user's own
// rights, for the account a machine whose root is its vault makes on its
// first start, so `scuro ssh NAME` logs in there with no setup. Only public
// keys are read; a machine that is not such a machine ignores them.
func LoginKeys() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	files := make([]string, 0, len(sshPublicKeys)+1)
	// The key `scuro ssh -setup` tells ssh to use for VMs comes first: it is
	// the one ssh offers, and it may not be one of the default names.
	if f := SetupIdentity(home); f != "" {
		files = append(files, f+".pub")
	}
	for _, name := range sshPublicKeys {
		files = append(files, filepath.Join(home, ".ssh", name))
	}
	var lines []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil || len(b) > 16<<10 {
			continue
		}
		lines = append(lines, strings.TrimSpace(string(b)))
	}
	keys, _ := proto.LoginKeys(lines)
	return keys
}

// SetupIdentity is the key file named in the block that `scuro ssh -setup`
// wrote to ~/.ssh/config, or "" if there is none.
func SetupIdentity(home string) string {
	b, err := os.ReadFile(filepath.Join(home, ".ssh", "config"))
	if err != nil || len(b) > 1<<20 {
		return ""
	}
	in := false
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == SSHBlockBegin:
			in = true
		case line == SSHBlockEnd:
			return ""
		case in && strings.HasPrefix(line, "IdentityFile "):
			f := strings.TrimSpace(strings.TrimPrefix(line, "IdentityFile "))
			if f == "~" || strings.HasPrefix(f, "~/") {
				f = filepath.Join(home, strings.TrimPrefix(f, "~"))
			}
			if filepath.IsAbs(f) {
				return f
			}
			return ""
		}
	}
	return ""
}
