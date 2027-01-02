package app

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"scuro/internal/buildinfo"
	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
	"scuro/internal/kernelstore"
	"scuro/internal/policy"
	"scuro/internal/term"
	"scuro/internal/upgrade"
)

// PackageDir is where a Scuro package keeps its files for all users.
const PackageDir = "/usr/share/scuro"

// PackageReleaseDir is where the Scuro package keeps its signed kernel and
// images.
const PackageReleaseDir = PackageDir + "/release"

// UpgradeDeps says where the facts of an upgrade plan come from. Every function
// that is nil gets the real one.
type UpgradeDeps struct {
	Be Backend
	// Offline does not ask kernel.org for newer Linux versions.
	Offline bool
	// Source: there is a Scuro directory that can build images. Specs names the
	// images that have a build file in it.
	Source bool
	Specs  []string
	// Rebuild says whether the isolated builder can make an image of this
	// user again. It gives nil for an image that is built from its build file in
	// Specs instead. nil: this is not asked.
	Rebuild func(im helperipc.ImageInfo) *upgrade.ImageRebuild
	// ReleaseDirs hold signed kernels and images that came with Scuro.
	ReleaseDirs []string
	// KeyDir is the directory with the user's signing keys.
	KeyDir string

	Agent       string // identity of the guest agent of this Scuro
	Selected    func(kind string) (*kernelstore.Info, error)
	Bundle      func(kind, path string) (*kernelstore.Info, error)
	CheckHost   func(k *kernelstore.Info) error // why this host cannot boot k
	News        func(kind string, k *kernelstore.Info, offline bool) KernelNews
	Volumes     func() []DriverVolume
	ImageKeys   func() ([]imagesig.PublicKey, error)
	ReleaseKeys func(kernel bool) string
	Programs    func(be Backend) []upgrade.Program
}

// KernelNews is what a new build of a selected kernel would change.
type KernelNews struct {
	Newer, Version, Unchecked string
	Retained                  bool // the build directory of the kernel is there
	Buildable                 bool // the kernel build files are installed
}

// UpgradeFacts are the facts of a plan, with the files that carry it out.
type UpgradeFacts struct {
	upgrade.Facts
	// KernelBundles and ImageBundles are the signed kernels (by kind) and image
	// directories (by name) in the installed package.
	KernelBundles, ImageBundles map[string]string
	// ImageBytes is the stored size of each image, and VaultBytes the size of
	// each vault.
	ImageBytes, VaultBytes map[string]uint64
}

func (d UpgradeDeps) withDefaults() UpgradeDeps {
	if d.KeyDir == "" {
		d.KeyDir = DefaultKeyDir()
	}
	if d.ReleaseDirs == nil {
		d.ReleaseDirs = []string{PackageReleaseDir}
	}
	if d.Agent == "" {
		d.Agent = buildinfo.Current().Agent
	}
	store := kernelstore.New(KernelStoreDir, KernelKeysDir)
	if d.Selected == nil {
		d.Selected = store.Current
	}
	if d.Bundle == nil {
		d.Bundle = func(kind, path string) (*kernelstore.Info, error) {
			f, err := os.Open(path)
			if err != nil {
				return nil, err
			}
			defer f.Close()
			return store.ReadBundle(kind, f)
		}
	}
	if d.CheckHost == nil {
		d.CheckHost = store.CheckHost
	}
	if d.News == nil {
		d.News = readKernelNews
	}
	if d.Volumes == nil {
		d.Volumes = func() []DriverVolume {
			return ReadDriverVolumes(helperipc.DefaultVolumesDir, helperipc.DefaultImageKeysDir)
		}
	}
	if d.ImageKeys == nil {
		d.ImageKeys = func() ([]imagesig.PublicKey, error) { return imagesig.LoadDir(helperipc.DefaultImageKeysDir, nil) }
	}
	if d.ReleaseKeys == nil {
		d.ReleaseKeys = func(kernel bool) string {
			dir := helperipc.DefaultImageKeysDir
			if kernel {
				dir = KernelKeysDir
			}
			return publicKeyID(filepath.Join(dir, helperipc.ReleaseKeyFile))
		}
	}
	if d.Programs == nil {
		d.Programs = runningPrograms
	}
	return d
}

// ReadUpgradeFacts reads what an upgrade plan depends on. It changes nothing
// and needs no privileges. It needs a running router, and it judges only the
// machines that the caller can manage.
func ReadUpgradeFacts(d UpgradeDeps) (*UpgradeFacts, error) {
	d = d.withDefaults()
	get := func(req helperipc.Request) (*helperipc.Response, error) {
		resp, err := d.Be(req)
		if err != nil {
			return nil, &DaemonDown{Err: err}
		}
		if resp.Error != "" {
			return nil, errors.New(resp.Error)
		}
		return resp, nil
	}
	images, err := get(helperipc.Request{Op: helperipc.OpImages})
	if err != nil {
		return nil, err
	}
	vaults, err := get(helperipc.Request{Op: helperipc.OpVaults})
	if err != nil {
		return nil, err
	}
	vms, err := get(helperipc.Request{Op: helperipc.OpList, All: true})
	if err != nil {
		return nil, err
	}
	f := &UpgradeFacts{
		KernelBundles: map[string]string{}, ImageBundles: map[string]string{},
		ImageBytes: map[string]uint64{}, VaultBytes: map[string]uint64{},
	}
	for _, im := range images.Images {
		f.ImageBytes[im.Name] = im.StoredBytes
	}
	for _, v := range vaults.Vaults {
		f.VaultBytes[v.Name] = uint64(max(v.MiB, 0)) << 20
	}
	f.Agent, f.Source = d.Agent, d.Source
	f.Programs = d.Programs(d.Be)
	f.CPU = d.kernel("cpu", f)
	f.GPU = d.kernel("gpu", f)
	volumes := d.Volumes()
	f.Driver = driverFacts(volumes, f.GPU.SHA256)
	f.Images = d.images(images.Images, f)
	f.Machines = machineFacts(d.Be, vms.VMs, vaults.Vaults, volumes, os.Getuid())
	for _, v := range vaults.Vaults {
		saved := slices.ContainsFunc(f.Machines, func(m upgrade.Machine) bool { return m.Name == v.Name })
		if !saved && v.Mode == helperipc.VaultSealed && !v.Empty && v.Boot != nil {
			f.Vaults = append(f.Vaults, upgrade.Vault{Name: v.Name, Image: v.Boot.Image})
		}
	}
	return f, nil
}

// kernel reads the facts of the selected kernel of one kind.
func (d UpgradeDeps) kernel(kind string, f *UpgradeFacts) upgrade.KernelFacts {
	var k upgrade.KernelFacts
	for _, dir := range d.ReleaseDirs {
		path := filepath.Join(dir, kind+".tar")
		// A bundle that does not verify against the trusted keys of this host
		// cannot be installed, so it is not a newer kernel. The same is true for
		// a kernel for another architecture, whatever its release is.
		b, err := d.Bundle(kind, path)
		if err != nil {
			continue
		}
		if d.CheckHost(b) != nil {
			k.Foreign = b.Architecture
			continue
		}
		if k.Package == nil || b.Release > k.Package.Release {
			k.Package = &upgrade.Build{Release: b.Release, Version: b.Version, SHA256: b.KernelSHA256, Publisher: b.KeyID}
			f.KernelBundles[kind] = path
		}
	}
	info, err := d.Selected(kind)
	if err != nil && !errors.Is(err, kernelstore.ErrNotInstalled) {
		k.Problem = term.ErrText(err)
		return k
	}
	if err != nil {
		if kind == "cpu" { // a missing GPU kernel means that no GPU is set up
			news := d.News(kind, nil, d.Offline)
			k.NewerVersion, k.Buildable = news.Version, news.Buildable
		}
		return k
	}
	k.Selected, k.Version, k.SHA256, k.Release, k.Publisher = true, info.Version, info.KernelSHA256, info.Release, info.KeyID
	k.Local = info.KeyID == publicKeyID(filepath.Join(d.KeyDir, "kernel-signing.pub"))
	k.Scuro = info.KeyID == d.ReleaseKeys(true)
	if k.Package != nil && k.Package.Publisher == k.Publisher && kind != "gpu" {
		return k // the package is the only source of newer builds
	}
	news := d.News(kind, info, d.Offline)
	k.Newer, k.NewerVersion, k.Unchecked = news.Newer, news.Version, news.Unchecked
	k.Buildable, k.Retained = news.Buildable, news.Retained
	return k
}

// publicKeyID is the ID of a public key file, or "" without a usable one. It
// only tells publishers apart. Signatures are checked against trusted keys.
func publicKeyID(path string) string {
	data, err := ReadSmallFile(path, 16<<10)
	if err != nil {
		return ""
	}
	k, err := imagesig.ParsePublic(data)
	if err != nil {
		return ""
	}
	return k.ID
}

// readKernelNews compares the selected kernel with a new build of it. k is nil
// when no kernel is selected.
func readKernelNews(kind string, k *kernelstore.Info, offline bool) KernelNews {
	return kernelNews(KernelBuildScript(), kind, k, offline)
}

func kernelNews(script, kind string, k *kernelstore.Info, offline bool) KernelNews {
	n := compareKernel(script, kind, k, offline)
	// Without its build directory or kernel.org, the options that count most can still
	// be read: the config is in the signed kernel release.
	if script != "" && k != nil && n.Newer == "" && kernelUnprotected(script, kind, k) {
		n.Newer, n.Unchecked = "This kernel lacks protections against processor flaws", ""
	}
	return n
}

func compareKernel(script, kind string, k *kernelstore.Info, offline bool) KernelNews {
	n := KernelNews{Buildable: script != ""}
	if script == "" {
		if k != nil {
			n.Unchecked = "The kernel build files are not installed, so this kernel was not compared"
		}
		return n
	}
	if k == nil {
		if !offline {
			n.Version, _ = NewestKernel(script, kind)
		}
		return n
	}
	installed, _, _ := strings.Cut(k.Version, "-")
	n.Version = installed
	build, err := RetainedKernelBuild(KernelWorkDir(), k)
	n.Retained = err == nil
	if n.Retained {
		current, reason, err := KernelIsCurrent(script, kind, build, offline)
		switch {
		case err != nil:
			n.Unchecked = "Could not check for a newer kernel: " + term.ErrText(err)
		case !current:
			n.Newer = reason
			if v, ok := strings.CutPrefix(reason, "Linux "); ok {
				n.Version, _, _ = strings.Cut(v, " ")
			}
		}
		return n
	}
	if offline {
		n.Unchecked = "Its build directory is gone, so this kernel was not compared"
		return n
	}
	newest, err := NewestKernel(script, kind)
	switch {
	case err != nil:
		n.Unchecked = "Could not check for a newer kernel: " + term.ErrText(err)
	case upgrade.VersionLess(installed, newest):
		n.Version, n.Newer = newest, "Linux "+newest+" replaces "+installed
	}
	return n
}

// runningPrograms compares the running router and helper with their installed
// programs.
func runningPrograms(be Backend) []upgrade.Program {
	r := &ReportData{}
	ReadBuilds(r, ReportDeps{Be: be})
	var out []upgrade.Program
	for _, c := range r.Builds {
		name := map[string]string{"daemon_router": "router", "helper": "helper"}[c.Component]
		if name == "" || c.Running == nil || c.Installed == nil {
			continue
		}
		out = append(out, upgrade.Program{Name: name, Running: c.Running.Version, Installed: c.Installed.Version, Differs: c.Status == "different"})
	}
	return out
}

// images reads the facts of the installed images, and of the ones in the Scuro
// package.
func (d UpgradeDeps) images(list []helperipc.ImageInfo, f *UpgradeFacts) []upgrade.Image {
	packaged := map[string]*upgrade.Build{}
	keys, err := d.ImageKeys()
	for _, dir := range d.ReleaseDirs {
		if err != nil {
			break
		}
		paths, _ := filepath.Glob(filepath.Join(dir, "*", "manifest.json"))
		for _, path := range paths {
			dir := filepath.Dir(path)
			name := filepath.Base(dir)
			b := packagedImage(dir, name, keys)
			if b != nil && (packaged[name] == nil || b.Release > packaged[name].Release) {
				packaged[name], f.ImageBundles[name] = b, dir
			}
		}
	}
	local, release := publicKeyID(filepath.Join(d.KeyDir, "image-signing.pub")), d.ReleaseKeys(false)
	var out []upgrade.Image
	for _, im := range list {
		u := upgrade.Image{
			Name: im.Name, Release: im.Release, Manifest: im.Manifest, Publisher: im.Publisher,
			Disk: im.Boot == "disk", Problem: im.Error,
			KernelVersion: im.Kernel, KernelSHA256: im.KernelSHA256, Agent: im.AgentSHA256,
			Package: packaged[im.Name], Spec: slices.Contains(d.Specs, im.Name),
		}
		if im.Publisher != "" {
			u.Local, u.Scuro = im.Publisher == local, im.Publisher == release
		}
		if d.Rebuild != nil && u.Local && !u.Disk && u.Problem == "" {
			u.Rebuild = d.Rebuild(im)
		}
		for _, kind := range []string{"cpu", "gpu"} {
			if strings.HasSuffix(im.Kernel, "-scuro-"+kind) {
				u.KernelKind = kind
			}
		}
		out = append(out, u)
	}
	return out
}

// packagedImage reads the signed manifest of an image in the Scuro package, or
// gives nil when no trusted key signed it.
func packagedImage(dir, name string, keys []imagesig.PublicKey) *upgrade.Build {
	data, err := ReadSmallFile(filepath.Join(dir, "manifest.json"), 64<<10)
	if err != nil {
		return nil
	}
	sig, err := ReadSmallFile(filepath.Join(dir, "manifest.sig"), imagesig.MaxSignatureFile)
	if err != nil {
		return nil
	}
	signer, err := imagesig.Verify(keys, name, data, sig)
	if err != nil {
		return nil
	}
	var m Manifest
	if json.Unmarshal(data, &m) != nil {
		return nil
	}
	return &upgrade.Build{Release: m.Release, Publisher: signer, Manifest: fmt.Sprintf("sha256:%x", sha256.Sum256(data))}
}

// machineFacts reads the facts of the machines that belong to uid.
func machineFacts(be Backend, vms []helperipc.VMInfo, vaults []helperipc.VaultInfo, volumes []DriverVolume, uid int) []upgrade.Machine {
	var out []upgrade.Machine
	for _, v := range vms {
		mine := v.Definition != "" || v.OwnerUID != nil && *v.OwnerUID == uid
		if !mine {
			continue
		}
		m := upgrade.Machine{
			Name: v.Name, Label: v.Label, Image: v.Image, NoAgent: v.NoAgent,
			Running: State(v) != helperipc.StateStopped, Paused: State(v) == helperipc.StatePaused, Saved: v.Definition != "",
			Manifest: v.Manifest, KernelSHA256: v.KernelSHA256,
		}
		driver := v.Driver
		if p, _, err := VMPolicy(be, v.Name); err == nil {
			m.KernelKind, m.Pins = p.Boot.Kernel, p.Image.Digests
			m.NamedDriver = p.GPU.Mode == policy.GPUVFIO && p.GPU.Driver != "" && p.GPU.Driver != "auto"
		} else {
			m.Problem = term.Sentence(term.ErrText(err))
		}
		if i := slices.IndexFunc(vaults, func(w helperipc.VaultInfo) bool { return w.Name == v.Name }); i >= 0 {
			w := vaults[i]
			boot, unfinished := w.Boot, false
			if w.Upgrade == helperipc.VaultUpgradeReady && w.UpgradeBoot != nil {
				boot, unfinished = w.UpgradeBoot, true // the next start uses it
			}
			// A vault that is empty or has no recorded boot was never set up.
			// Its next start seals it to the installed versions.
			m.Sealed = w.Mode == helperipc.VaultSealed && !w.Empty && (boot != nil || w.Error != "")
			if m.Sealed && w.Error != "" {
				m.Problem = w.Error
			}
			m.Unfinished = unfinished && !m.Running
			// A running machine is judged by what it runs. Its vault follows
			// when it stops.
			if m.Sealed && !m.Running && boot != nil {
				m.Manifest = boot.ManifestDigest
				m.KernelSHA256, driver = boot.Parts()
			}
		}
		m.PicksDriver = !m.NamedDriver && driver != ""
		m.NewerDriver = m.PicksDriver && newerDriver(volumes, driver)
		out = append(out, m)
	}
	return out
}

// UpgradeLabel names a component of the plan in a table: "CPU Kernel", "VM web".
func UpgradeLabel(i upgrade.Item) string {
	switch i.Component {
	case upgrade.Kernel:
		return KindLabel(i.Name) + " Kernel"
	case upgrade.Images:
		return "Image " + term.Clean(i.Name)
	case upgrade.GPU:
		if i.Name == "driver" {
			return "GPU Driver"
		}
		return "GPU Kernel"
	case upgrade.Machines:
		return "VM " + term.Clean(i.Name)
	}
	return term.UpperFirst(i.Name)
}

// UpgradeActionLabel says what scuro upgrade does with a component.
func UpgradeActionLabel(i upgrade.Item) string {
	if i.State == upgrade.Unknown {
		return "Not Compared"
	}
	var label string
	switch i.Action {
	case upgrade.Install:
		label = "Install from Package"
	case upgrade.Rebuild:
		label = "Build Here"
	case upgrade.Restart:
		label = "Restart"
	case upgrade.UpgradeVault:
		label = "Upgrade Vault"
	case upgrade.Manual:
		return "Manual"
	default:
		return "None"
	}
	switch {
	case len(i.WaitsFor) > 0:
		return "Waits for " + term.Clean(strings.Join(i.WaitsFor, ", "))
	case i.NeedsRestart:
		return "Needs Restart"
	}
	return label
}

// UpgradeItem is one component in the JSON of scuro upgrade -check.
type UpgradeItem struct {
	upgrade.Item
	// Ready: scuro upgrade does this step without another option.
	Ready bool `json:"ready"`
}
