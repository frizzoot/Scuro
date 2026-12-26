// Package systemlist is the format of a system list: what an image whose
// machines keep their system in their vault ("root": "vault" in
// workload.json) installs on a machine's first start. `scuro build` writes
// it into the image, from debootstrap --make-tarball; the agent reads it.
//
// The list is inside the signed, verity-protected image, so what a machine
// installs is decided when the image is built and signed, never by a mirror:
// each package must match the size and SHA-256 the list gives.
package systemlist

import (
	"archive/tar"
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"scuro/internal/strictjson"
)

// Dir is where an image keeps its system list. It holds:
//
//	system.json  what to install and where from (Config)
//	Packages     the archive's entries for exactly those packages
//	seed.tar     debootstrap's own record of the install (debootstrap/...)
//	tree/        files laid over the new system once it is installed
const Dir = "/usr/lib/scuro/system"

// Names inside Dir.
const (
	ConfigFile   = "system.json"
	PackagesFile = "Packages"
	SeedFile     = "seed.tar"
	TreeDir      = "tree"
)

// DebCache is where debootstrap looks for the packages.
const DebCache = "/var/cache/apt/archives/"

// Config is system.json.
type Config struct {
	Suite   string `json:"suite"`   // e.g. trixie
	Variant string `json:"variant"` // debootstrap variant, e.g. minbase
	Arch    string `json:"arch"`    // e.g. amd64
	// Sources are the software sources (archive base URLs, https only)
	// tried in order for each package, for example deb.debian.org and then
	// a snapshot.debian.org date whose packages never go away.
	Sources []string `json:"sources"`
	// Lists is the apt lists file name of the archive's Packages index in
	// the seed; debootstrap reads the package entries from there.
	Lists string `json:"lists"`
}

var (
	wordRE    = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	listsRE   = regexp.MustCompile(`^[A-Za-z0-9._~+-]{1,200}_Packages$`)
	debNameRE = regexp.MustCompile(`^[A-Za-z0-9._~%+:-]{1,200}\.deb$`)
	poolRE    = regexp.MustCompile(`^pool/[A-Za-z0-9._~%+/:-]{1,400}\.deb$`)
	pkgNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,100}$`)
	hexRE     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Limits on what a list may ask for.
const (
	MaxFile    = 8 << 20 // Packages, debpaths
	MaxSeed    = 64 << 20
	maxPackage = 1 << 30
	maxTotal   = 8 << 30
)

// ParseConfig decodes and checks system.json.
func ParseConfig(b []byte) (*Config, error) {
	var c Config
	if err := strictjson.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("system.json: %w", err)
	}
	return &c, c.Validate()
}

// Encode is the system.json form of c.
func (c *Config) Encode() ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	return append(b, '\n'), err
}

// Validate checks every field.
func (c *Config) Validate() error {
	var errs []error
	if !wordRE.MatchString(c.Suite) {
		errs = append(errs, fmt.Errorf("system: bad suite %q", c.Suite))
	}
	if !wordRE.MatchString(c.Variant) {
		errs = append(errs, fmt.Errorf("system: bad variant %q", c.Variant))
	}
	if !wordRE.MatchString(c.Arch) {
		errs = append(errs, fmt.Errorf("system: bad arch %q", c.Arch))
	}
	if !listsRE.MatchString(c.Lists) {
		errs = append(errs, fmt.Errorf("system: bad lists name %q", c.Lists))
	}
	if len(c.Sources) == 0 {
		errs = append(errs, errors.New("system: no software sources"))
	}
	for _, s := range c.Sources {
		u, err := url.Parse(s)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			errs = append(errs, fmt.Errorf("system: software source %q must be a plain https URL", s))
		}
	}
	return errors.Join(errs...)
}

// ListsName is the file name debootstrap gives the package index of a mirror.
func (c *Config) ListsName(source string) string {
	rest := source
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	rest = strings.TrimRight(strings.ReplaceAll(rest, "/", "_"), "_")
	return rest + "_dists_" + c.Suite + "_main_binary-" + c.Arch + "_Packages"
}

// Mirror is the source whose index the list carries: debootstrap's second
// stage looks for the index under that mirror's name.
func (c *Config) Mirror() (string, error) {
	for _, s := range c.Sources {
		if c.ListsName(s) == c.Lists {
			return s, nil
		}
	}
	return "", fmt.Errorf("system: the list's index %s belongs to none of its sources", c.Lists)
}

// SourceHost is a software source's host name, for messages.
func SourceHost(s string) string {
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		return u.Host
	}
	return s
}

// Package is one package of the list.
type Package struct {
	Name         string
	Version      string
	Architecture string
	Source       string
	Origin       string
	Filename     string // path in the archive, pool/...
	Size         int64
	SHA256       string
	Dest         string // where debootstrap expects it, DebCache + file name
	// Depends are the packages it needs (Depends and Pre-Depends), the
	// first choice of each alternative, without versions.
	Depends []string
}

// ParsePackages reads an archive Packages index: the fields the install
// needs, by package name. A name listed twice is an error; the index the
// agent reads holds one entry per package.
func ParsePackages(r io.Reader) (map[string]Package, error) {
	out := map[string]Package{}
	err := eachPackage(r, func(p Package) error {
		if _, dup := out[p.Name]; dup {
			return fmt.Errorf("Packages: %s is listed twice", p.Name)
		}
		out[p.Name] = p
		return nil
	})
	return out, err
}

// ParseAll reads a full archive index, which lists some packages once per
// version.
func ParseAll(r io.Reader) (map[string][]Package, error) {
	out := map[string][]Package{}
	err := eachPackage(r, func(p Package) error {
		out[p.Name] = append(out[p.Name], p)
		return nil
	})
	return out, err
}

func eachPackage(r io.Reader, fn func(Package) error) error {
	return eachStanza(r, func(st string) error {
		var p Package
		for _, line := range strings.Split(st, "\n") {
			if line == "" || line[0] == ' ' || line[0] == '\t' {
				continue // a continued field the install does not need
			}
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				return fmt.Errorf("Packages: bad line %q", line)
			}
			v = strings.TrimSpace(v)
			switch k {
			case "Package":
				p.Name = v
			case "Version":
				p.Version = v
			case "Architecture":
				p.Architecture = v
			case "Source":
				p.Source = v
			case "Origin":
				p.Origin = v
			case "Filename":
				p.Filename = v
			case "Size":
				n, err := strconv.ParseInt(v, 10, 64)
				if err != nil {
					return fmt.Errorf("Packages: %s: bad size %q", p.Name, v)
				}
				p.Size = n
			case "SHA256":
				p.SHA256 = v
			case "Depends", "Pre-Depends":
				p.Depends = append(p.Depends, dependNames(v)...)
			}
		}
		if p.Name == "" {
			return nil
		}
		return fn(p)
	})
}

// DestVersion is the version in a debootstrap file name, name_VERSION_arch.deb
// with ":" written as "%3a".
func DestVersion(name, dest string) (string, error) {
	base := path.Base(dest)
	rest, ok := strings.CutPrefix(base, name+"_")
	if !ok || !strings.HasSuffix(rest, ".deb") {
		return "", fmt.Errorf("system: %s: bad path %q", name, dest)
	}
	rest = strings.TrimSuffix(rest, ".deb")
	i := strings.LastIndex(rest, "_")
	if i <= 0 {
		return "", fmt.Errorf("system: %s: bad path %q", name, dest)
	}
	v, err := url.PathUnescape(rest[:i])
	if err != nil {
		return "", fmt.Errorf("system: %s: bad path %q", name, dest)
	}
	return v, nil
}

// Pick chooses, for each package of the seed, the entry of the full index with
// the version debootstrap downloaded.
func Pick(paths map[string]string, all map[string][]Package) (map[string]Package, error) {
	out := map[string]Package{}
	var errs []error
	for name, dest := range paths {
		v, err := DestVersion(name, dest)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		found := false
		for _, p := range all[name] {
			if p.Version == v {
				out[name] = p
				found = true
				break
			}
		}
		if !found {
			errs = append(errs, fmt.Errorf("system: %s %s is in the seed but not in Packages", name, v))
		}
	}
	return out, errors.Join(errs...)
}

// dependNames takes the first package of each alternative in a Depends
// field, without version or architecture qualifiers.
func dependNames(v string) []string {
	var out []string
	for _, alt := range strings.Split(v, ",") {
		first, _, _ := strings.Cut(alt, "|")
		name := strings.Fields(first)
		if len(name) == 0 {
			continue
		}
		n, _, _ := strings.Cut(name[0], ":")
		out = append(out, n)
	}
	return out
}

// Closure is roots and everything they need, by name, in name order.
func Closure(index map[string]Package, roots ...string) ([]string, error) {
	seen := map[string]bool{}
	queue := append([]string(nil), roots...)
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		if seen[n] {
			continue
		}
		p, ok := index[n]
		if !ok {
			return nil, fmt.Errorf("Packages: %s is needed but not in the index", n)
		}
		seen[n] = true
		queue = append(queue, p.Depends...)
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out, nil
}

// FilterPackages keeps the index entries of the named packages at the given
// versions, unchanged, in name order.
func FilterPackages(index []byte, want map[string]string) ([]byte, error) {
	kept := map[string]string{}
	err := eachStanza(bytes.NewReader(index), func(st string) error {
		var name, version string
		for _, line := range strings.Split(st, "\n") {
			if v, ok := strings.CutPrefix(line, "Package: "); ok {
				name = strings.TrimSpace(v)
			} else if v, ok := strings.CutPrefix(line, "Version: "); ok {
				version = strings.TrimSpace(v)
			}
		}
		if v, ok := want[name]; ok && v == version {
			kept[name] = st
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	var missing []string
	for n := range want {
		if _, ok := kept[n]; !ok {
			missing = append(missing, n)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, fmt.Errorf("Packages: no entry for %s", strings.Join(missing, ", "))
	}
	order := make([]string, 0, len(kept))
	for n := range kept {
		order = append(order, n)
	}
	sort.Strings(order)
	var b bytes.Buffer
	for _, n := range order {
		b.WriteString(kept[n])
		b.WriteString("\n\n")
	}
	return b.Bytes(), nil
}

// eachStanza calls fn with each blank-line separated entry, without its
// trailing newline.
func eachStanza(r io.Reader, fn func(string) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	var cur []string
	flush := func() error {
		if len(cur) == 0 {
			return nil
		}
		err := fn(strings.Join(cur, "\n"))
		cur = cur[:0]
		return err
	}
	for sc.Scan() {
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			if err := flush(); err != nil {
				return err
			}
			continue
		}
		cur = append(cur, line)
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return flush()
}

// SeedPaths returns debootstrap's debpaths from the seed: which file each
// package must be in. It also checks that the seed holds only debootstrap's
// own directory, so unpacking it cannot write anywhere else in the system.
func SeedPaths(seed io.Reader) (map[string]string, error) {
	tr := tar.NewReader(seed)
	var debpaths []byte
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("seed: %w", err)
		}
		name := path.Clean(strings.TrimPrefix(h.Name, "./"))
		if name != "debootstrap" && !strings.HasPrefix(name, "debootstrap/") {
			return nil, fmt.Errorf("seed: %q is outside debootstrap/", h.Name)
		}
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeDir {
			return nil, fmt.Errorf("seed: %q is not a plain file or directory", h.Name)
		}
		if name == "debootstrap/debpaths" {
			if debpaths != nil {
				return nil, errors.New("seed: two debootstrap/debpaths")
			}
			if debpaths, err = ReadAtMost(tr, MaxFile); err != nil {
				return nil, fmt.Errorf("seed: debootstrap/debpaths: %w", err)
			}
		}
	}
	if debpaths == nil {
		return nil, errors.New("seed: no debootstrap/debpaths")
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(debpaths), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) != 2 {
			return nil, fmt.Errorf("seed: bad debpaths line %q", line)
		}
		if _, twice := out[f[0]]; twice {
			return nil, fmt.Errorf("seed: %s is listed twice in debpaths", f[0])
		}
		out[f[0]] = f[1]
	}
	return out, nil
}

// ReadAtMost reads all of r, and fails when that is more than limit bytes: a
// list that is cut short would look complete.
func ReadAtMost(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("over %d bytes", limit)
	}
	return b, nil
}

// Plan joins the seed's paths with the index's entries: one checked package
// for every file debootstrap will look for, in name order.
func Plan(paths map[string]string, index map[string]Package) ([]Package, error) {
	var out []Package
	var total int64
	var errs []error
	for name, dest := range paths {
		p, ok := index[name]
		switch {
		case !pkgNameRE.MatchString(name):
			errs = append(errs, fmt.Errorf("system: bad package name %q", name))
			continue
		case !ok:
			errs = append(errs, fmt.Errorf("system: %s is in the seed but not in Packages", name))
			continue
		case !strings.HasPrefix(dest, DebCache) || !debNameRE.MatchString(strings.TrimPrefix(dest, DebCache)):
			errs = append(errs, fmt.Errorf("system: %s: bad path %q", name, dest))
			continue
		}
		if err := p.Check(); err != nil {
			errs = append(errs, err)
			continue
		}
		p.Dest = dest
		total += p.Size
		out = append(out, p)
	}
	if total > maxTotal {
		errs = append(errs, fmt.Errorf("system: %d bytes of packages is over the limit", total))
	}
	if len(out) == 0 && len(errs) == 0 {
		errs = append(errs, errors.New("system: the list names no packages"))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, errors.Join(errs...)
}

// Check reports whether p can be fetched and checked safely.
func (p Package) Check() error {
	switch {
	case !poolRE.MatchString(p.Filename) || strings.Contains(p.Filename, ".."):
		return fmt.Errorf("system: %s: bad archive path %q", p.Name, p.Filename)
	case !hexRE.MatchString(p.SHA256):
		return fmt.Errorf("system: %s: no SHA-256", p.Name)
	case p.Size <= 0 || p.Size > maxPackage:
		return fmt.Errorf("system: %s: bad size %d", p.Name, p.Size)
	}
	return nil
}
