package proto

import (
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Login is the account a machine whose root is its vault makes for its
// owner on its first start: the owner's host login name, a uid, the
// machine's host name and the public keys `scuro ssh` logs in with. The
// router hands it to the agent with the other per-VM settings (CAReply).
type Login struct {
	Name     string   `json:"name"`
	UID      int      `json:"uid"`
	Hostname string   `json:"hostname"`
	Keys     []string `json:"keys,omitempty"`
}

// Limits on what a Login carries.
// The keys travel in one frame (MaxFrame) with the rest of the settings.
const (
	MaxLoginKeys     = 8
	maxLoginKeyLen   = 2048
	maxLoginKeyBytes = 6 << 10
)

var (
	loginNameRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	hostnameRE  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	keyTypes    = map[string]bool{
		"ssh-ed25519": true, "ssh-rsa": true,
		"ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true, "ecdsa-sha2-nistp521": true,
		"sk-ssh-ed25519@openssh.com": true, "sk-ecdsa-sha2-nistp256@openssh.com": true,
	}
)

// LoginUID is the uid a machine gives its owner's account: the host uid
// when it is an ordinary user's, so files keep their owner between host and
// machine, else 1000, Debian's first user.
func LoginUID(hostUID int) int {
	if hostUID >= 1000 && hostUID < 60000 {
		return hostUID
	}
	return 1000
}

// ValidLoginName reports whether s can be an account name in the machine.
func ValidLoginName(s string) bool { return loginNameRE.MatchString(s) && s != "root" }

// LoginKeys keeps the usable keys of lines, without comments, within the
// limits, and says what it left out.
func LoginKeys(lines []string) (keys []string, skipped []string) {
	total := 0
	for _, line := range lines {
		k, err := CheckLoginKey(strings.TrimSpace(line))
		switch {
		case err != nil:
			skipped = append(skipped, err.Error())
		case len(keys) == MaxLoginKeys || total+len(k) > maxLoginKeyBytes:
			skipped = append(skipped, "login key: over the limit of keys a machine takes")
		default:
			keys = append(keys, k)
			total += len(k)
		}
	}
	return keys, skipped
}

// CheckLoginKey checks one public key line (TYPE BASE64 [COMMENT]) and
// returns it without its comment, so nothing from the host but the key
// reaches the machine's authorized_keys.
func CheckLoginKey(line string) (string, error) {
	if len(line) > maxLoginKeyLen || strings.ContainsAny(line, "\r\n\x00") {
		return "", errors.New("login key: too long or more than one line")
	}
	f := strings.Fields(line)
	if len(f) < 2 || !keyTypes[f[0]] {
		return "", errors.New("login key: not a public key this machine's sshd takes")
	}
	blob, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil || len(blob) < 4+len(f[0]) || string(blob[4:4+len(f[0])]) != f[0] {
		return "", fmt.Errorf("login key: the %s key data is not valid", f[0])
	}
	return f[0] + " " + f[1], nil
}

// Validate checks every field.
func (l *Login) Validate() error {
	var errs []error
	if !ValidLoginName(l.Name) {
		errs = append(errs, fmt.Errorf("login: %q is not an account name a machine can have", l.Name))
	}
	if l.UID < 1000 || l.UID >= 60000 {
		errs = append(errs, fmt.Errorf("login: uid %d is outside 1000-59999", l.UID))
	}
	if !hostnameRE.MatchString(l.Hostname) {
		errs = append(errs, fmt.Errorf("login: %q is not a host name", l.Hostname))
	}
	if len(l.Keys) > MaxLoginKeys {
		errs = append(errs, fmt.Errorf("login: %d keys, the limit is %d", len(l.Keys), MaxLoginKeys))
	}
	total := 0
	for _, k := range l.Keys {
		total += len(k)
		if _, err := CheckLoginKey(k); err != nil {
			errs = append(errs, err)
		}
	}
	if total > maxLoginKeyBytes {
		errs = append(errs, fmt.Errorf("login: %d bytes of keys, the limit is %d", total, maxLoginKeyBytes))
	}
	return errors.Join(errs...)
}
