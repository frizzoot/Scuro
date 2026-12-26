// Package packageinventory records installed dpkg metadata without executing
// programs from an image. It does not attest file contents or repository origin.
package packageinventory

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"scuro/internal/strictjson"
)

const Path = "usr/lib/scuro/inventory.json"
const MaxSize = 4 << 20

const (
	InstalledCoverage = "installed-package-records; file contents not verified"
	BootstrapCoverage = "bootstrap-package-inputs; only selected files are included"
)

type Package struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	Architecture  string `json:"architecture"`
	Source        string `json:"source"`
	SourceVersion string `json:"source_version"`
	Origin        string `json:"origin"`
}

// Inventory covers installed package records or the inputs of a Debian bootstrap.
// Origin is the optional package metadata field, not an inferred repository.
type Inventory struct {
	Schema       int       `json:"schema_version"`
	Manager      string    `json:"package_manager"`
	Distribution string    `json:"distribution"`
	Release      string    `json:"release"`
	Codename     string    `json:"codename"`
	Coverage     string    `json:"coverage"`
	Unmanaged    string    `json:"unmanaged_files"`
	Packages     []Package `json:"packages"`
}

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,127}$`)
var archRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
var versionRE = regexp.MustCompile(`^[0-9][A-Za-z0-9.+:~\-]{0,511}$`)
var distroRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

func valid(p Package) bool {
	return nameRE.MatchString(p.Name) && nameRE.MatchString(p.Source) &&
		versionRE.MatchString(p.Version) && versionRE.MatchString(p.SourceVersion) &&
		archRE.MatchString(p.Architecture) && p.Origin != "" && len(p.Origin) <= 256 &&
		utf8.ValidString(p.Origin) && strings.IndexFunc(p.Origin, unicode.IsControl) < 0
}

// DebianPackage normalizes the identity fields shared by Debian package indexes
// and the installed status database.
func DebianPackage(name, version, arch, source, origin string) (Package, error) {
	p := Package{Name: name, Version: version, Architecture: arch, Source: name, SourceVersion: version, Origin: origin}
	if p.Origin == "" {
		p.Origin = "unknown"
	}
	if source != "" {
		words := strings.Fields(source)
		switch {
		case len(words) == 1:
			p.Source = words[0]
		case len(words) == 2 && strings.HasPrefix(words[1], "(") && strings.HasSuffix(words[1], ")"):
			p.Source = words[0]
			p.SourceVersion = words[1][1 : len(words[1])-1]
		default:
			return Package{}, errors.New("inventory: invalid source package")
		}
	}
	if !valid(p) {
		return Package{}, fmt.Errorf("inventory: invalid package identity %q", p.Name)
	}
	return p, nil
}

// FromDPKG reads the actual status database before metadata cleanup. Removed
// records are excluded; incomplete installed states refuse the inventory.
func FromDPKG(r io.Reader) (*Inventory, error) {
	inv := &Inventory{Schema: 1, Manager: "dpkg", Distribution: "unknown", Release: "unknown", Codename: "unknown", Coverage: InstalledCoverage, Unmanaged: "unknown", Packages: []Package{}}
	scan := bufio.NewScanner(io.LimitReader(r, 64<<20+1))
	scan.Buffer(make([]byte, 4096), 1<<20)
	fields := map[string]string{}
	var previous string
	total := 0
	flush := func() error {
		if len(fields) == 0 {
			return nil
		}
		status := strings.Fields(fields["Status"])
		if len(status) != 3 {
			return errors.New("inventory: malformed dpkg status")
		}
		if status[2] == "not-installed" || status[2] == "config-files" {
			return nil
		}
		if status[1] != "ok" || status[2] != "installed" {
			return errors.New("inventory: incomplete package installation")
		}
		p, err := DebianPackage(fields["Package"], fields["Version"], fields["Architecture"],
			fields["Source"], fields["Origin"])
		if err != nil {
			return err
		}
		inv.Packages = append(inv.Packages, p)
		if len(inv.Packages) > 20000 {
			return errors.New("inventory: too many packages")
		}
		return nil
	}
	for scan.Scan() {
		line := scan.Text()
		total += len(line) + 1
		if total > 64<<20 {
			return nil, errors.New("inventory: status database too large")
		}
		if line == "" {
			if err := flush(); err != nil {
				return nil, err
			}
			fields = map[string]string{}
			previous = ""
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if previous == "" {
				return nil, errors.New("inventory: orphan continuation")
			}
			// Descriptions can span many lines; identity fields cannot.
			switch previous {
			case "Package", "Version", "Architecture", "Source", "Origin", "Status":
				return nil, errors.New("inventory: continued identity field")
			}
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok || key == "" {
			return nil, errors.New("inventory: malformed dpkg record")
		}
		if _, ok := fields[key]; ok {
			return nil, errors.New("inventory: duplicate dpkg field")
		}
		fields[key] = strings.TrimSpace(value)
		previous = key
	}
	if err := scan.Err(); err != nil {
		return nil, err
	}
	if err := flush(); err != nil {
		return nil, err
	}
	if len(inv.Packages) == 0 {
		return nil, errors.New("inventory: no installed packages")
	}
	sort.Slice(inv.Packages, func(i, j int) bool { return key(inv.Packages[i]) < key(inv.Packages[j]) })
	for i := 1; i < len(inv.Packages); i++ {
		if key(inv.Packages[i-1]) == key(inv.Packages[i]) {
			return nil, errors.New("inventory: duplicate installed package")
		}
	}
	return inv, nil
}

func key(p Package) string { return p.Name + "\x00" + p.Architecture }

// Encode produces a bounded, deterministic document with no build timestamps.
func Encode(inv *Inventory) ([]byte, error) {
	if inv.Schema != 1 || inv.Manager != "dpkg" || !distroRE.MatchString(inv.Distribution) ||
		!distroRE.MatchString(inv.Release) || !distroRE.MatchString(inv.Codename) ||
		(inv.Coverage != InstalledCoverage && inv.Coverage != BootstrapCoverage) ||
		inv.Unmanaged != "unknown" || len(inv.Packages) == 0 || len(inv.Packages) > 20000 {
		return nil, errors.New("inventory: unsupported schema or coverage")
	}
	for i, p := range inv.Packages {
		if !valid(p) || (i > 0 && key(inv.Packages[i-1]) >= key(p)) {
			return nil, errors.New("inventory: invalid, duplicate or unsorted package")
		}
	}
	data, err := json.MarshalIndent(inv, "", "  ")
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')
	if len(data) > MaxSize {
		return nil, errors.New("inventory: document too large")
	}
	return data, nil
}

// Decode accepts only the canonical schema, rejecting duplicate/unknown JSON
// fields, trailing values and package identities that cannot be represented.
func Decode(data []byte) (*Inventory, error) {
	if len(data) > MaxSize {
		return nil, errors.New("inventory: document too large")
	}
	var inv Inventory
	if err := strictjson.Unmarshal(data, &inv); err != nil {
		return nil, err
	}
	canonical, err := Encode(&inv)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(data, canonical) {
		return nil, errors.New("inventory: noncanonical document")
	}
	return &inv, nil
}
