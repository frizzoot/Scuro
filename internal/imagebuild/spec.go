// Package imagebuild turns an image spec into a signed, dm-verity protected
// Scuro guest image. The same inputs give the same root hash.
package imagebuild

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"scuro/internal/arch"
	"scuro/internal/strictjson"
	"scuro/internal/translation"
)

// SpecVersion is the only spec schema version.
const SpecVersion = 1

// MaxSpecSize bounds a spec file.
const MaxSpecSize = 64 << 10

// File is a program or data file copied into the image.
type File struct {
	Src    string `json:"src"`
	Dest   string `json:"dest"`
	SHA256 string `json:"sha256,omitempty"` // refuse to build unless Src has this checksum
}

// Spec describes one image. Relative paths are relative to the Scuro source
// tree; "~/", ${VAR} and ${VAR:-default} are expanded from the environment.
type Spec struct {
	Version int    `json:"version"`
	Name    string `json:"name"`
	Kernel  string `json:"kernel"` // vmlinuz to boot with
	// Architecture is the processor of the programs in the image, as Debian names
	// it. Empty means that of this computer. The isolated builder can also make an
	// image with programs for arm64 on an amd64 computer. The VM translates them.
	Architecture string `json:"architecture,omitempty"`
	// Images are built from Debian. Release and Snapshot override the defaults
	// in images/mkosi/mkosi.conf.
	Release   string   `json:"release,omitempty"`    // e.g. trixie
	Snapshot  string   `json:"snapshot,omitempty"`   // package archive date, YYYYMMDDTHHMMSSZ
	Packages  []string `json:"packages,omitempty"`   // extra packages from the pinned snapshot
	Repos     []string `json:"repos,omitempty"`      // extra archive components, e.g. non-free
	NVIDIA    string   `json:"nvidia,omitempty"`     // driver version; adds user space, modules, GPU tools
	Workload  string   `json:"workload,omitempty"`   // file installed as /etc/scuro/workload.json
	Files     []File   `json:"files,omitempty"`      // programs copied into the image
	Trees     []string `json:"trees,omitempty"`      // directories copied over the image root
	LoginHome string   `json:"login_home,omitempty"` // give the workload user this home and a login shell
	// System makes an image whose machines keep their system in their vault
	// (its workload says "root": "vault"). The image holds only the agent, a
	// few installer tools and the signed list of the system's packages; each
	// machine installs the system on its first start.
	System *SystemSpec `json:"system,omitempty"`
	// Needs declares what the workload cannot run without. A system image
	// always needs its vault, and a workload with writable paths its scratch
	// disk; the build adds those itself. The signed manifest carries the
	// result, so a start whose policy lacks it is refused before boot.
	Needs *Needs `json:"needs,omitempty"`
}

// Needs are the resources an image's workload cannot run without.
type Needs struct {
	Vault   bool `json:"vault,omitempty"`
	Scratch bool `json:"scratch,omitempty"`
	// Sources are the hosts a system image installs from on a machine's
	// first start, and Login that it serves ssh (port 22) to the host. The
	// build sets both for a system image.
	Sources []string `json:"sources,omitempty"`
	Login   bool     `json:"login,omitempty"`
}

// SystemSpec is what a machine whose root is its vault gets on its first
// start: debootstrap's minimal base for the spec's release and snapshot,
// plus these packages.
type SystemSpec struct {
	Packages []string `json:"packages,omitempty"`
	Tree     string   `json:"tree,omitempty"` // files laid over the installed system
}

var (
	nameRE     = regexp.MustCompile(`^[a-z0-9_-]+$`)
	pkgRE      = regexp.MustCompile(`^[a-z0-9][a-z0-9+.:=~_-]*$`)
	repoRE     = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
	releaseRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)
	snapshotRE = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z$`)
	nvidiaRE   = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)
	sha256RE   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	destPathRE = regexp.MustCompile(`^/[A-Za-z0-9_./+-]+$`)
)

// MkosiDir is where the mkosi config lives, relative to the source tree.
const MkosiDir = "images/mkosi"

// ValidName reports whether s is a legal image name.
func ValidName(s string) bool { return nameRE.MatchString(s) }

// ParseSpec decodes a spec strictly: unknown fields, trailing data and
// oversized documents are errors.
func ParseSpec(data []byte) (*Spec, error) {
	if len(data) > MaxSpecSize {
		return nil, fmt.Errorf("spec is %d bytes, limit is %d", len(data), MaxSpecSize)
	}
	var s Spec
	if err := strictjson.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("spec: %w", err)
	}
	return &s, nil
}

// LoadSpec reads and parses a spec file. It does not validate it, because flags
// may still fill in or override fields.
func LoadSpec(path string) (*Spec, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxSpecSize+1))
	if err != nil {
		return nil, err
	}
	s, err := ParseSpec(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return s, nil
}

// Validate checks every field. Paths are not checked for existence here.
func (s *Spec) Validate() error {
	if s.Version == 0 {
		s.Version = SpecVersion
	}
	if s.Version != SpecVersion {
		return fmt.Errorf("spec version %d is not supported (want %d)", s.Version, SpecVersion)
	}
	if !ValidName(s.Name) {
		return fmt.Errorf("bad image name %q (use lowercase letters, digits, - and _)", s.Name)
	}
	if s.Kernel == "" {
		return errors.New("no kernel (the vmlinuz to boot with)")
	}
	if s.Release != "" && !releaseRE.MatchString(s.Release) {
		return fmt.Errorf("bad release %q", s.Release)
	}
	if s.Architecture != "" && s.Architecture != arch.Host() && !translation.Supports(arch.Host(), s.Architecture) {
		return fmt.Errorf("this computer cannot build or run an image with programs for %q", s.Architecture)
	}
	if s.Snapshot != "" && !snapshotRE.MatchString(s.Snapshot) {
		return fmt.Errorf("bad snapshot %q (want a date like 20261103T182726Z)", s.Snapshot)
	}
	for _, p := range s.Packages {
		if !pkgRE.MatchString(p) {
			return fmt.Errorf("bad package name %q", p)
		}
	}
	for _, r := range s.Repos {
		if !repoRE.MatchString(r) {
			return fmt.Errorf("bad repository component %q", r)
		}
	}
	if s.NVIDIA != "" && !nvidiaRE.MatchString(s.NVIDIA) {
		return fmt.Errorf("bad NVIDIA version %q", s.NVIDIA)
	}
	for _, f := range s.Files {
		if f.Src == "" || strings.ContainsAny(f.Src, " \t\n") {
			return fmt.Errorf("file src %q: must be set and contain no spaces", f.Src)
		}
		if !destPathRE.MatchString(f.Dest) || strings.Contains(f.Dest, "..") {
			return fmt.Errorf("file dest %q: must be an absolute path inside the image", f.Dest)
		}
		if f.SHA256 != "" && !sha256RE.MatchString(f.SHA256) {
			return fmt.Errorf("file %s: sha256 must be 64 lowercase hex digits", f.Src)
		}
	}
	for _, t := range s.Trees {
		if t == "" || strings.ContainsAny(t, " \t\n") {
			return fmt.Errorf("tree %q: must be set and contain no spaces", t)
		}
	}
	if strings.ContainsAny(s.Workload, " \t\n") {
		return fmt.Errorf("workload %q: no spaces, please", s.Workload)
	}
	if s.LoginHome != "" && !destPathRE.MatchString(s.LoginHome) {
		return fmt.Errorf("login_home %q: must be an absolute path", s.LoginHome)
	}
	if s.System != nil {
		return s.validateSystem()
	}
	return nil
}

// validateSystem checks a spec whose machines keep their system in their
// vault. The image itself is not built from packages, so the fields that add
// to it do not apply: the system's own packages and files go in "system".
func (s *Spec) validateSystem() error {
	if s.Workload == "" {
		return errors.New(`system: needs a workload file that says "root": "vault"`)
	}
	switch {
	case len(s.Packages) > 0:
		return errors.New(`system: list the machine's packages in system.packages, not packages`)
	case len(s.Trees) > 0:
		return errors.New(`system: give the machine's files as system.tree, not trees`)
	case len(s.Files) > 0, len(s.Repos) > 0, s.NVIDIA != "", s.LoginHome != "":
		return errors.New("system: files, repos, nvidia and login_home do not apply. The machine's user installs what they need")
	}
	for _, p := range s.System.Packages {
		if !pkgRE.MatchString(p) || strings.ContainsAny(p, "=:") {
			return fmt.Errorf("system: bad package name %q", p)
		}
	}
	if strings.ContainsAny(s.System.Tree, " \t\n") {
		return fmt.Errorf("system: tree %q: no spaces, please", s.System.Tree)
	}
	return nil
}

// Programs is the processor of the programs when the VM must translate them, or "".
func (s *Spec) Programs() string {
	if s.Architecture == arch.Host() {
		return ""
	}
	return s.Architecture
}

// MarshalIndent renders the spec the way it is saved to disk.
func (s *Spec) MarshalIndent() ([]byte, error) {
	c := *s
	c.Version = SpecVersion
	out, err := json.MarshalIndent(&c, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// ExpandPath expands a leading "~/" and ${VAR} references, and makes the result
// absolute against root when it is relative. An unset variable is an error, so
// a typo cannot turn into a path under /.
func ExpandPath(p, root string) (string, error) {
	var missing string
	out := os.Expand(p, func(k string) string {
		name, def, hasDef := strings.Cut(k, ":-")
		v, ok := os.LookupEnv(name)
		if hasDef && (!ok || v == "") {
			return def
		}
		if !ok && missing == "" {
			missing = name
		}
		return v
	})
	if missing != "" {
		return "", fmt.Errorf("%s: environment variable %s is not set", p, missing)
	}
	if out == "~" || strings.HasPrefix(out, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		out = home + out[1:]
	}
	if !strings.HasPrefix(out, "/") {
		out = root + "/" + out
	}
	return out, nil
}
