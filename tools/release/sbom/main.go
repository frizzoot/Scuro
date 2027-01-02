// Command sbom writes CycloneDX 1.5 for Scuro binaries, host tools and named
// signed images. Package versions come only from authenticated built inventories,
// never requested spec names or package-manager queries on the host. A named image
// that is missing is an error, so that no list looks complete without it.
//
// go run ./tools/release/sbom [-images NAME,...] [-image-dir DIR] [-image-keys DIR]
// Local build artifacts require explicit -local-builds. No image is booted.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"scuro/internal/buildinfo"
	"scuro/internal/helper"
	"scuro/internal/helperipc"
	"scuro/internal/imageinventory"
	"scuro/internal/vm"
)

type hash struct {
	Alg     string `json:"alg"`
	Content string `json:"content"`
}
type prop struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
type component struct {
	BOMRef     string      `json:"bom-ref"`
	Type       string      `json:"type"`
	Name       string      `json:"name"`
	Version    string      `json:"version,omitempty"`
	PURL       string      `json:"purl,omitempty"`
	Hashes     []hash      `json:"hashes,omitempty"`
	Properties []prop      `json:"properties,omitempty"`
	Components []component `json:"components,omitempty"`
}
type dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}
type bom struct {
	BOMFormat    string       `json:"bomFormat"`
	SpecVersion  string       `json:"specVersion"`
	Version      int          `json:"version"`
	Metadata     any          `json:"metadata"`
	Components   []component  `json:"components"`
	Dependencies []dependency `json:"dependencies"`
}

var qemu, _, _ = vm.QEMU(runtime.GOARCH)

// hostTools are what Scuro runs or needs at build time. scope is "runtime"
// (needed to run VMs) or "build" (needed to build images/the guest kernel).
var hostTools = []struct {
	name, scope string
	cmd         []string          // prints a version line
	pkgs        map[string]string // package names per package manager, for the notes
}{
	{qemu, "runtime", []string{qemu, "--version"}, nil},
	{"nft", "runtime", []string{"nft", "--version"}, nil},
	{"systemctl", "runtime", []string{"systemctl", "--version"}, nil},
	{"setpriv", "runtime", []string{"setpriv", "--version"}, nil},
	{"swtpm", "runtime", []string{"swtpm", "--version"}, nil},
	{"mkfs.ext4", "runtime", []string{"mkfs.ext4", "-V"}, nil},
	{"ssh", "runtime", []string{"ssh", "-V"}, nil},
	{"mkosi", "build", []string{"mkosi", "--version"}, nil},
	{"mkfs.erofs", "build", []string{"mkfs.erofs", "--version"}, nil},
	{"veritysetup", "build", []string{"veritysetup", "--version"}, nil},
	{"cc", "build", []string{"cc", "--version"}, nil},
}

func sh(name string, args ...string) string {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil && len(out) == 0 {
		return ""
	}
	s := strings.TrimSpace(string(out))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	return s
}

var verRe = regexp.MustCompile(`v?\d+(\.\d+)+[\w.~+-]*`)

func sha(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func main() {
	root := flag.String("root", ".", "scuro source tree")
	out := flag.String("o", "-", "output file (- for stdout)")
	images := flag.String("images", "debian", "comma-separated image names to include, or none for programs and host tools only")
	imageDir := flag.String("image-dir", "/var/lib/scuro/images", "signed image directory")
	keysDir := flag.String("image-keys", "/etc/scuro/image-keys", "explicitly trusted public image keys")
	local := flag.Bool("local-builds", false, "allow caller-owned local build artifacts and keys; does not alter host trust")
	flag.Parse()

	var comps []component
	var deps []dependency
	add := func(c component) { comps = append(comps, c) }

	// 1. Go binaries.
	appRef := "scuro-binaries"
	var binRefs []string
	bins, _ := filepath.Glob(filepath.Join(*root, "bin", "*"))
	sort.Strings(bins)
	for _, b := range bins {
		base := filepath.Base(b)
		if st, err := os.Stat(filepath.Join(*root, "cmd", base)); err != nil || !st.IsDir() {
			continue // SBOM.txt, SHA256SUMS: only built commands
		}
		info := sh("go", "version", "-m", b)
		goVer := ""
		if m := regexp.MustCompile(`: (go[\d.]+)`).FindStringSubmatch(info); m != nil {
			goVer = m[1]
		}
		ref := "bin-" + base
		binRefs = append(binRefs, ref)
		version, err := programVersion(b)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		add(component{BOMRef: ref, Type: "application", Name: base, Version: version,
			Hashes:     []hash{{"SHA-256", sha(b)}},
			Properties: []prop{{"scuro:go-toolchain", goVer}, {"scuro:deps", "go standard library only"}}})
	}
	if len(binRefs) == 0 {
		fmt.Fprintln(os.Stderr, "note: no binaries in bin/; run `make build` first for hashes")
	}
	if out, _ := exec.Command("go", "version").Output(); len(out) > 0 {
		f := strings.Fields(string(out))
		if len(f) >= 3 {
			add(component{BOMRef: "go-toolchain", Type: "application", Name: "go", Version: strings.TrimPrefix(f[2], "go"),
				PURL: "pkg:golang/std@" + strings.TrimPrefix(f[2], "go")})
		}
	}
	deps = append(deps, dependency{appRef, binRefs})

	// 2. Host tools.
	for _, t := range hostTools {
		p, err := exec.LookPath(t.cmd[0])
		if err != nil {
			add(component{BOMRef: "tool-" + t.name, Type: "application", Name: t.name,
				Properties: []prop{{"scuro:scope", t.scope}, {"scuro:installed", "false"}}})
			continue
		}
		c := component{BOMRef: "tool-" + t.name, Type: "application", Name: t.name,
			Properties: []prop{{"scuro:scope", t.scope}, {"scuro:path", p}}}
		c.Version = verRe.FindString(sh(t.cmd[0], t.cmd[1:]...))
		if h := sha(p); h != "" {
			c.Hashes = []hash{{"SHA-256", h}}
		}
		add(c)
	}

	// 3. Actual images; specifications are not package evidence.
	want := map[string]bool{}
	list := strings.Split(*images, ",")
	if *images == "none" {
		list = nil
	}
	for _, name := range list {
		name = strings.TrimSpace(name)
		if !helperipc.ValidImageName(name) {
			fmt.Fprintln(os.Stderr, "invalid image name")
			os.Exit(1)
		}
		want[name] = true
	}
	names := make([]string, 0, len(want))
	for name := range want {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		img, refs, err := imageComponent(context.Background(), *imageDir, name, *keysDir, !*local)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if len(refs) == 0 {
			fmt.Fprintf(os.Stderr, "note: the %s image records no packages, so the list has none for it\n", name)
		}
		add(img)
		deps = append(deps, dependency{img.BOMRef, refs})
	}

	doc := bom{BOMFormat: "CycloneDX", SpecVersion: "1.5", Version: 1,
		Metadata: map[string]any{
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"component": component{BOMRef: appRef, Type: "application", Name: "scuro"},
			"tools":     []map[string]string{{"name": "scuro tools/release/sbom"}},
		},
		Components: comps, Dependencies: deps}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err == nil {
		b = append(b, '\n')
		if *out == "-" {
			_, err = os.Stdout.Write(b)
		} else {
			err = os.WriteFile(*out, b, 0o644)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// programVersion asks one of Scuro's own programs what it was built from. A
// build that is not a release names its revision too.
func programVersion(path string) (string, error) {
	out, err := exec.Command(path, "version", "-json").Output()
	if err != nil {
		return "", fmt.Errorf("%s version: %w", path, err)
	}
	var id buildinfo.Identity
	if err := json.Unmarshal(out, &id); err != nil {
		return "", fmt.Errorf("%s version: %w", path, err)
	}
	if err := id.Validate(); err != nil {
		return "", fmt.Errorf("%s version: %w", path, err)
	}
	if id.Version == buildinfo.Unknown && id.Revision != buildinfo.Unknown {
		return id.Revision, nil
	}
	return id.Version, nil
}

// imageComponent never presents a spec or a host package version as image data.
func imageComponent(ctx context.Context, dir, name, keysDir string, requireRoot bool) (component, []string, error) {
	ref := "image-" + name
	img := component{BOMRef: ref, Type: "container", Name: name,
		Properties: []prop{{"scuro:package-coverage", "unknown"}, {"scuro:unmanaged-files", "unknown"}}}
	if _, err := os.Stat(filepath.Join(dir, name)); errors.Is(err, os.ErrNotExist) {
		return img, nil, fmt.Errorf("the %s image is not in %s. Install it, name the directory of a local build with -image-dir, "+
			"or use -images none to list only programs and host tools", name, dir)
	} else if err != nil {
		return img, nil, err
	}
	keys, err := helper.LoadTrustedKeys(keysDir, requireRoot)
	if err != nil {
		return img, nil, err
	}
	measured, err := imageinventory.Read(ctx, dir, name, requireRoot, keys)
	if err != nil {
		return img, nil, err
	}
	img.Version = fmt.Sprintf("release-%d", measured.Release)
	if measured.ManifestDigest != "" {
		img.Properties = append(img.Properties, prop{"scuro:manifest-digest", measured.ManifestDigest})
	}
	if measured.Inventory == nil {
		img.Properties = append(img.Properties, prop{"scuro:inventory-status", "not-recorded-in-signed-image"})
		return img, nil, nil
	}
	img.Properties[0].Value = measured.Inventory.Coverage
	scope := "host-image-keys"
	if !requireRoot {
		scope = "explicit-local-build-keys"
	}
	img.Properties = append(img.Properties, prop{"scuro:inventory-status", "verified"},
		prop{"scuro:inventory-authentication", "signed-manifest+dm-verity+inventory-sha256"},
		prop{"scuro:trust-scope", scope}, prop{"scuro:inventory-sha256", measured.InventoryDigest},
		prop{"scuro:distribution", measured.Inventory.Distribution}, prop{"scuro:release", measured.Inventory.Release}, prop{"scuro:codename", measured.Inventory.Codename},
		prop{"scuro:verity-root-hash", measured.RootHash})
	var refs []string
	for _, p := range measured.Inventory.Packages {
		r := ref + "/deb/" + p.Name + "/" + p.Architecture
		refs = append(refs, r)
		query := url.Values{"arch": []string{p.Architecture}}
		escape := func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
		namespace := ""
		if measured.Inventory.Distribution != "unknown" {
			namespace = escape(measured.Inventory.Distribution) + "/"
		}
		if measured.Inventory.Codename != "unknown" {
			query.Set("distro", measured.Inventory.Codename)
		}
		img.Components = append(img.Components, component{BOMRef: r, Type: "library", Name: p.Name, Version: p.Version,
			PURL: "pkg:deb/" + namespace + escape(p.Name) + "@" + escape(p.Version) + "?" + query.Encode(),
			Properties: []prop{{"scuro:architecture", p.Architecture}, {"scuro:origin", p.Origin},
				{"scuro:origin-evidence", "Debian package metadata Origin field when present; otherwise unknown"},
				{"scuro:source-package", p.Source}, {"scuro:source-version", p.SourceVersion}}})
	}
	return img, refs, nil
}
