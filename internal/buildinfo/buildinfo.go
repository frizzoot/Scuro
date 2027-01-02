// Package buildinfo provides immutable diagnostic build identity.
// It is not an authentication or attestation claim.
package buildinfo

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync"
)

const Unknown = "unknown"
const maxBinary = 128 << 20

// Identity is safe to print after Validate; no paths, timestamps or environment.
type Identity struct {
	Version     string `json:"version"`
	Revision    string `json:"revision"`
	SourceState string `json:"source_state"`
	GoVersion   string `json:"go_version"`
	GOOS        string `json:"goos"`
	GOARCH      string `json:"goarch"`
	SHA256      string `json:"sha256,omitempty"`
	// Agent identifies the guest agent of this source: the hash of that agent
	// built without a revision, so two revisions with the same agent code have
	// the same value. It is not the hash of an installed file.
	Agent string `json:"agent_sha256,omitempty"`
}

var releaseRE = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?(?:\+[A-Za-z0-9.-]+)?$`)

func hexString(s string, size int) bool {
	if len(s) != size {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func word(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func (i Identity) Validate() error {
	if len(i.Version) > 64 || (i.Version != Unknown && !releaseRE.MatchString(i.Version)) ||
		(i.Revision != Unknown && !hexString(i.Revision, 40) && !hexString(i.Revision, 64)) ||
		(i.SourceState != "clean" && i.SourceState != "modified" && i.SourceState != Unknown) ||
		!word(i.GOOS) || !word(i.GOARCH) || i.GoVersion == "" || len(i.GoVersion) > 128 {
		return errors.New("invalid build identity")
	}
	for _, c := range i.GoVersion {
		if c < 32 || c > 126 {
			return errors.New("invalid Go version")
		}
	}
	if i.SHA256 != "" && (!strings.HasPrefix(i.SHA256, "sha256:") || !hexString(strings.TrimPrefix(i.SHA256, "sha256:"), 64)) {
		return errors.New("invalid executable digest")
	}
	if i.Agent != "" && !hexString(i.Agent, 64) {
		return errors.New("invalid agent identity")
	}
	return nil
}

// ParseStamp validates the provenance used by the linker and ELF build ID.
func ParseStamp(id string, i Identity) (Identity, error) {
	p := strings.Split(id, ":")
	if len(p) != 5 || p[0] != "scuro.v1" {
		return Identity{}, errors.New("this build of Scuro does not name its source. Use make build")
	}
	i.Version, i.Revision, i.SourceState, i.Agent = p[1], p[2], p[3], p[4]
	if i.Agent == Unknown {
		i.Agent = ""
	}
	if err := i.Validate(); err != nil {
		return Identity{}, err
	}
	return i, nil
}

// HashExecutable hashes one regular executable descriptor, bounded in size.
// It never opens a caller-selected path; callers own the descriptor.
func HashExecutable(f *os.File) (string, error) {
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > maxBinary || st.Mode().Perm()&0111 == 0 {
		return "", errors.New("not a regular file, or too large")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxBinary+1))
	if err != nil {
		return "", err
	}
	after, err := f.Stat()
	if err != nil {
		return "", err
	}
	if n != st.Size() || after.Size() != st.Size() || !after.ModTime().Equal(st.ModTime()) {
		return "", errors.New("executable changed during inspection")
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

var stamp = Unknown // set by Make from the same value as the ELF build ID

var selfOnce sync.Once
var self Identity

// Current hashes the actual running inode, even after an atomic installation
// replaced its pathname. This result is immutable for the process lifetime.
func Current() Identity {
	selfOnce.Do(func() {
		self = Identity{Version: Unknown, Revision: Unknown, SourceState: Unknown, GoVersion: runtime.Version(), GOOS: runtime.GOOS, GOARCH: runtime.GOARCH}
		if i, err := ParseStamp(stamp, self); err == nil {
			self = i
		}
		if runtime.GOOS != "linux" {
			return
		}
		f, err := os.Open("/proc/self/exe")
		if err != nil {
			return
		}
		defer f.Close()
		if digest, err := HashExecutable(f); err == nil {
			self.SHA256 = digest
		}

	})
	return self
}

type Component struct {
	SourceDiffers bool      `json:"source_differs,omitempty"`
	Component     string    `json:"component"`
	VM            string    `json:"vm,omitempty"`
	Running       *Identity `json:"running,omitempty"`
	Installed     *Identity `json:"installed,omitempty"`
	Status        string    `json:"status"`
	Note          string    `json:"note,omitempty"`
}

// Compare concerns executable bytes, not trust, health or provenance validity.
func (c *Component) Compare() {
	c.Status = Unknown
	if c.Running != nil && c.Installed != nil && c.Running.Validate() == nil && c.Installed.Validate() == nil && c.Running.SHA256 != "" && c.Installed.SHA256 != "" {
		c.Status = "matching"
		if c.Running.SHA256 != c.Installed.SHA256 {
			c.Status = "different"
		}
	}
}

// SameSource compares only known clean provenance. A modified checkout is not
// an exact source identity; use artifact hashes when comparing the same binary.
func SameSource(a, b Identity) (same, known bool) {
	if a.Validate() != nil || b.Validate() != nil || a.SourceState != "clean" || b.SourceState != "clean" || a.Revision == Unknown || b.Revision == Unknown || a.Version == Unknown || b.Version == Unknown {
		return false, false
	}
	return a.Version == b.Version && a.Revision == b.Revision && a.GoVersion == b.GoVersion && a.GOOS == b.GOOS && a.GOARCH == b.GOARCH, true
}

func (i Identity) String() string {
	if i.Validate() != nil {
		return Unknown
	}
	rev := i.Revision
	if len(rev) > 12 {
		rev = rev[:12]
	}
	state := map[string]string{"clean": "clean source", "modified": "local changes", Unknown: "source unknown"}[i.SourceState]
	return fmt.Sprintf("%s (%s, %s, %s)", i.Version, rev, state, i.GoVersion)
}

func VersionCommand(w io.Writer, program string, args []string) error {
	if len(args) > 1 || len(args) == 1 && args[0] != "-json" {
		return fmt.Errorf("Usage: %s version [-json]", program)
	}
	i := Current()
	if len(args) == 1 {
		return json.NewEncoder(w).Encode(i)
	}
	_, err := fmt.Fprintf(w, "%s %s\n", program, i.String())
	return err
}
