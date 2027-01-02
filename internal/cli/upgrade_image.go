package cli

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"scuro/internal/app"
	"scuro/internal/buildinfo"
	"scuro/internal/helperipc"
	"scuro/internal/imagebuild"
	"scuro/internal/imagesig"
	"scuro/internal/kernelstore"
	"scuro/internal/recipe"
	"scuro/internal/term"
	"scuro/internal/upgrade"
)

// imageRebuilds finds out which images of this user the isolated builder can
// make again. It only reads: the saved recipes, the recipes of Scuro and the
// state of this host.
type imageRebuilds struct {
	root     string // directory with the recipes and workloads of Scuro
	store    recipe.Store
	keys     []imagesig.PublicKey // that the host trusts
	signer   imagesig.PublicKey   // of this user
	agent    string
	lookPath func(string) (string, error)
	kernel   func(*imagebuild.Resolved) *kernelstore.Info
	debian   *helperipc.ImageInfo // the image that the builder starts
}

// rebuildInput is everything that decides what the new build has in it, and the
// build that it replaces.
type rebuildInput struct {
	Replaces       string          `json:"replaces"`
	Spec           imagebuild.Spec `json:"spec"`
	WorkloadSHA256 string          `json:"workload_sha256"`
	Compression    string          `json:"compression"`
	KernelSHA256   string          `json:"kernel_sha256"`
	AgentSHA256    string          `json:"agent_sha256"`
	Signer         string          `json:"signer"`
}

// rebuildReview is what a person agrees to: the build, and what Scuro was sure or not
// sure about. With the same inputs, a rebuild can need more attention than before.
type rebuildReview struct {
	rebuildInput
	State   upgrade.RebuildState `json:"state"`
	Reasons []string             `json:"reasons"` // for a review, without the words of a message
	Saved   bool                 `json:"saved"`   // the recipe is the saved one of the image
	Origin  recipe.Origin        `json:"origin"`
}

// rebuildPlan is a rebuild with the files and values that carry it out.
type rebuildPlan struct {
	upgrade.ImageRebuild
	image       helperipc.ImageInfo // the build that it replaces
	isolated    bool                // the image is, or can be, from the isolated builder
	resolved    *imagebuild.Resolved
	kernel      *kernelstore.Info // that the new build gets
	origin      recipe.Origin
	from        string
	compression string
}

// otherWays is for an image without a recipe that the isolated builder can use.
const otherWays = "If the image was imported, import it again. If it has a build file in a Scuro directory, add -root DIR"

// plan says how to make im again: with the same packages, or with the package
// archive of this Scuro if that is newer and newPackages is set.
func (h *imageRebuilds) plan(im helperipc.ImageInfo, newPackages bool) rebuildPlan {
	p := rebuildPlan{image: im, compression: "lz4", from: recipe.FromScuro}
	p.State, p.Signer, p.AgentSHA256 = upgrade.Rebuildable, h.signer.ID, h.agent
	reasons := []string{}
	review := func(reason, format string, a ...any) {
		p.State, reasons = upgrade.NeedsReview, append(reasons, reason)
		p.Problems = append(p.Problems, fmt.Sprintf(format, a...))
	}
	var blocked []string
	b := &imagebuild.Builder{Root: h.root}

	// shipped takes a recipe of this Scuro, for programs of this architecture.
	shipped := func(name, architecture string) (err error) {
		path := filepath.Join(h.root, "images", name, "spec.json")
		spec, err := imagebuild.LoadSpec(path)
		if err != nil {
			p.isolated = true // that is not known, so a review is needed
			return err
		}
		// The Debian machine image has an operating system. Only the source builds it.
		p.isolated = p.isolated || spec.System == nil && spec.NVIDIA == ""
		if p.origin, err = buildOrigin(h.root, path, nil); err != nil {
			return err
		}
		spec.Name, spec.Architecture = im.Name, architecture
		p.from, p.Recipe = snapshotFrom(spec, nil), originText(p.origin)
		p.resolved, err = b.ResolveBuilderPreview(*spec)
		return err
	}
	isShipped := func(name string) bool { return slices.Contains(specNames(h.root), name) }

	found, err := h.store.Find(im.Name, im.Manifest, h.keys)
	p.isolated = err != nil || found != nil // also if the recipe cannot be used
	switch {
	case err != nil:
		review("recipe_unusable", "The saved recipe cannot be used: %s", term.ErrText(err))
	case found == nil:
		review("recipe_missing", "No recipe is saved for this image")
	case !found.Verified || found.Publisher != im.Publisher:
		review("recipe_signature", "The saved recipe is not signed with the key of this image")
		found = nil
	case !found.Installed:
		review("recipe_other_build", "The saved recipe is for another build of this image")
	}
	switch {
	case found != nil:
		spec := found.Inputs.Spec
		p.origin, p.from, p.compression = found.Origin, found.Inputs.SnapshotFrom, found.Inputs.Compression
		p.Recipe = originText(found.Origin)
		if d, derr := imagebuild.LoadDefaults(h.root); derr == nil && d.Release == spec.Release && d.Snapshot > spec.Snapshot {
			p.NewerSnapshot = d.Snapshot
		}
		if p.NewPackages = newPackages && p.NewerSnapshot != ""; !p.NewPackages {
			p.resolved, err = b.ResolveSaved(spec, true)
			break
		}
		if spec.Snapshot, p.NewerSnapshot = p.NewerSnapshot, ""; isShipped(found.Origin.Recipe) && !found.Origin.Custom() {
			err = shipped(found.Origin.Recipe, spec.Architecture) // its packages can be different ones now
		} else {
			p.from = recipe.FromScuro
			p.resolved, err = b.ResolveSaved(spec, true)
		}
	case isShipped(im.Name):
		err = shipped(im.Name, "")
	default:
		p.State, p.Problems = upgrade.Blocked, append(p.Problems, otherWays)
		return p
	}
	if err != nil {
		p.State, p.Problems = upgrade.Blocked, append(p.Problems, "This Scuro cannot build the recipe: "+term.ErrText(err))
		if found == nil {
			p.Problems[len(p.Problems)-1] = otherWays // it did not come from the isolated builder
		}
		return p
	}
	in := rebuildInput{Replaces: im.Manifest, Spec: p.resolved.Spec, Compression: p.compression, AgentSHA256: h.agent, Signer: h.signer.ID}
	if in.WorkloadSHA256, err = workloadDigest(p.resolved); err != nil {
		blocked = append(blocked, term.ErrText(err))
	}
	if found != nil && in.WorkloadSHA256 != found.Inputs.WorkloadSHA256 {
		review("workload_changed", "This Scuro has another version of the %s workload", filepath.Base(filepath.Dir(in.Spec.Workload)))
	}
	if k := h.kernel(p.resolved); k != nil {
		p.kernel, p.KernelSHA256, in.KernelSHA256 = k, k.KernelSHA256, k.KernelSHA256
		if programs := p.resolved.Spec.Programs(); !k.Runs(programs) {
			blocked = append(blocked, "The signed CPU kernel cannot run programs for "+programs+". Update the kernel first")
		}
	} else {
		blocked = append(blocked, "The builder needs the signed CPU kernel: "+p.resolved.KernelProblem)
	}
	p.Snapshot = p.resolved.Spec.Snapshot
	p.Changes = p.changes()
	if found != nil && found.Installed { // another build can have had other packages
		p.Changes.Since(found.Inputs.Spec.Packages)
	}
	blocked = append(blocked, h.host(im.Name)...)
	if len(blocked) > 0 {
		p.State, p.Problems = upgrade.Blocked, append(p.Problems, blocked...)
	}
	if data, err := json.Marshal(rebuildReview{in, p.State, reasons, found != nil, p.origin}); err == nil {
		p.Review = fmt.Sprintf("sha256:%x", sha256.Sum256(data))
	}
	return p
}

// changes compares the build of p with the installed one, without the packages.
func (p *rebuildPlan) changes() *upgrade.RebuildChanges {
	spec := p.resolved.Spec
	c := &upgrade.RebuildChanges{AgentChanges: p.image.AgentSHA256 != p.AgentSHA256, Debian: spec.Release, Programs: spec.Programs(), Packages: append([]string{}, spec.Packages...)}
	c.Kernel.Installed = p.image.Kernel
	if p.kernel != nil {
		c.Kernel.New, c.Kernel.Changes = p.kernel.Version, p.image.KernelSHA256 != p.kernel.KernelSHA256
	}
	if vm, err := imagebuild.BuilderVMPolicy("scuro-builder"); err == nil {
		c.Builder = upgrade.RebuildBuilder{VCPUs: vm.Resources.VCPUs, MemoryMiB: vm.Resources.MemoryMiB, VaultMiB: vm.Resources.VaultMiB}
		for _, e := range vm.Network.Egress {
			c.Builder.Reads = append(c.Builder.Reads, e.Host)
		}
	}
	return c
}

// host says what this host still needs for a build of the image.
func (h *imageRebuilds) host(image string) []string {
	var out []string
	if !slices.ContainsFunc(h.keys, func(k imagesig.PublicKey) bool { return k.ID == h.signer.ID && !k.VolumeOnly && k.Allows(image) }) {
		out = append(out, "This host does not trust your signing key for this name. Run: scuro image key-status -name "+image)
	}
	switch {
	case h.debian == nil:
		out = append(out, "The builder needs the installed image debian")
	case h.debian.Error != "":
		out = append(out, "The builder cannot use the image debian: "+h.debian.Error)
	case h.debian.Release < h.debian.MinRelease:
		out = append(out, fmt.Sprintf("The builder cannot start the image debian. Its release is %d, and the minimum is %d", h.debian.Release, h.debian.MinRelease))
	}
	var missing []string
	for _, tool := range []string{"mkfs.erofs", "veritysetup", "sudo"} {
		if _, err := h.lookPath(tool); err != nil {
			missing = append(missing, tool)
		}
	}
	if len(missing) > 0 {
		out = append(out, "These programs are not installed: "+strings.Join(missing, ", "))
	}
	return out
}

// readImageRebuilds prepares imageRebuilds for this user and host. Without the
// installed recipes, no image can be made again.
func readImageRebuilds(root string) (*imageRebuilds, error) {
	if !imagebuild.HasPackageDefaults(root) {
		return nil, nil
	}
	store, err := recipeStore()
	if err != nil {
		return nil, err
	}
	keys, err := imagesig.LoadDir(helperipc.DefaultImageKeysDir, nil)
	if err != nil {
		return nil, err
	}
	signer, err := imagesig.ReadPublicFile(filepath.Join(app.DefaultKeyDir(), pubFile))
	if err != nil {
		return nil, nil // without a key, no image is from this user
	}
	debian, err := installedImage("debian")
	if err != nil {
		return nil, err
	}
	return &imageRebuilds{root: root, store: store, keys: keys, signer: signer, agent: buildinfo.Current().Agent,
		lookPath: defaultBuilderOps().lookPath, kernel: (*imagebuild.Resolved).KernelInfo, debian: debian}, nil
}

// rebuildPlan is the plan for im. Without the files of the isolated builder, it
// only says whether the image came from there.
func (u *upgrader) rebuildPlan(im helperipc.ImageInfo) rebuildPlan {
	if u.rebuilds != nil {
		return u.rebuilds.plan(im, u.o.packages)
	}
	p := rebuildPlan{image: im}
	p.State = upgrade.Blocked
	err := u.rebuildsErr
	var found *recipe.Found
	if err == nil {
		var store recipe.Store
		if store, err = recipeStore(); err == nil {
			found, err = store.Find(im.Name, im.Manifest, nil)
		}
	}
	switch {
	case err != nil:
		p.isolated, p.Problems = true, []string{"The saved recipe cannot be checked: " + term.ErrText(err)}
	case found != nil:
		p.isolated, p.Problems = true, []string{"The image has a saved recipe, but the files of the isolated builder are not installed. Install Scuro again"}
	}
	return p
}

// rebuild is the deps function of an upgrade plan. It remembers what it finds.
//
// The current directory must not decide what goes into an image. So a build file
// in a Scuro directory is used only for an image that is not from the isolated
// builder, or if the command names the image and the directory. nil: the build
// file is used, or there is no way to build the image.
func (u *upgrader) rebuild(im helperipc.ImageInfo) *upgrade.ImageRebuild {
	p := u.rebuildPlan(im)
	if u.specs[im.Name] != "" {
		if !p.isolated {
			return nil
		}
		if u.o.root != "" && u.o.image == im.Name {
			u.substitute = u.specs[im.Name]
			return nil
		}
	}
	if u.rebuilds == nil && !p.isolated {
		return nil
	}
	if u.portable == nil {
		u.portable = map[string]rebuildPlan{}
	}
	u.portable[im.Name] = p
	return &p.ImageRebuild
}

// isPortable reports whether a step is for the isolated builder.
func isPortable(i upgrade.Item) bool { return i.Action == upgrade.Rebuild && i.Rebuild != nil }

// showRebuild shows what the isolated builder would do for the image of i.
func (u *upgrader) showRebuild(i upgrade.Item) {
	p := u.portable[i.Name]
	rows := [][2]string{{"Recipe", p.Recipe}}
	if c := p.Changes; c != nil {
		if k := c.Kernel; k.New != "" {
			text := k.New
			switch {
			case !k.Changes:
				text += " (no change)"
			case k.Installed == k.New:
				text += " (same version, new build)"
			case k.Installed != "":
				text = k.Installed + " to " + text
			}
			rows = append(rows, [2]string{"Kernel", text})
		}
		agent := "From This Scuro Version"
		if !c.AgentChanges {
			agent += " (no change)"
		}
		rows = append(rows, [2]string{"Guest Agent", agent})
		debian := "Debian " + c.Debian
		if c.Programs != "" {
			debian += " for " + c.Programs
		}
		archive := debian + ", archive date " + snapshotDate(p.Snapshot)
		if c.Known && !p.NewPackages {
			archive += " (no change)"
		}
		rows = append(rows, [2]string{"Packages", archive})
		if p.NewerSnapshot != "" {
			rows = append(rows, [2]string{"Newer Archive", snapshotDate(p.NewerSnapshot) + ". To use it, add -update-packages"})
		}
		if !c.Known {
			rows = append(rows, [2]string{"Package List", strings.Join(c.Packages, " ")})
		}
		if len(c.Added) > 0 {
			rows = append(rows, [2]string{"Added", strings.Join(c.Added, " ")})
		}
		if len(c.Removed) > 0 {
			rows = append(rows, [2]string{"Removed", strings.Join(c.Removed, " ")})
		}
		rows = append(rows, [2]string{"Signing Key", p.Signer}, [2]string{"Builder", fmt.Sprintf("A temporary VM with %d vCPUs and %s of memory. It can only read from %s",
			c.Builder.VCPUs, term.SizeMiB(c.Builder.MemoryMiB), strings.Join(c.Builder.Reads, " and "))})
	}
	if used := u.usedBy(i.Name, ""); len(used) > 0 {
		rows = append(rows, [2]string{"Used By", strings.Join(used, ", ")})
	}
	term.UIRows(u.out, rows...)
	for _, text := range p.Problems {
		term.UIWarn(u.out, "%s", text)
	}
	fmt.Fprintln(u.out)
}

// showSubstitute warns that -root replaces the recipe of the isolated builder.
func (u *upgrader) showSubstitute() {
	if u.substitute != "" {
		term.UIWarn(u.out, "-root replaces the recipe of the isolated builder with the build file %s. The packages in the image can change", term.Clean(u.substitute))
	}
}

// rebuildImage builds an image again in the isolated builder. It stops if the
// image or anything that goes into the new build is not the reviewed one.
func (u *upgrader) rebuildImage(name string) error {
	reviewed := u.portable[name]
	changed := errors.New("the image, its recipe or this host changed after the review. Nothing was installed. Run the command again")
	// again is the current plan, if it is still the reviewed one.
	again := func() (p rebuildPlan, err error) {
		im, err := installedImage(name)
		if err != nil {
			return p, err
		}
		host, err := readImageRebuilds(u.rebuilds.root)
		if err != nil {
			return p, err
		}
		if im == nil || host == nil || im.Publisher != reviewed.Signer {
			return p, changed
		}
		if p = host.plan(*im, u.o.packages); p.State == upgrade.Blocked || p.Review != reviewed.Review {
			return p, changed
		}
		return p, nil
	}
	p, err := again()
	if err != nil {
		return err
	}
	key := filepath.Join(app.DefaultKeyDir(), keyFile)
	b := newImageBuilder(u.rebuilds.root, key, u.out, u.err)
	b.Unpinned, b.Compression, b.DeferMinRelease, b.Replaces, b.Publisher = false, p.compression, true, p.image.Manifest, reviewed.Signer
	r, err := b.ResolveSaved(p.resolved.Spec, false)
	if err != nil {
		return err
	}
	if r.KernelInfo().KernelSHA256 != p.KernelSHA256 {
		return changed
	}
	keeper, err := newRecipeKeeper(r, p.origin, p.from, p.compression, key, u.err)
	if err != nil {
		return err
	}
	b.BeforePublish = func() error { _, err := again(); return err }
	b.Published = keeper.published
	return runBuilderBuild(b, r, key, true, u.out, u.err)
}

// usedBy names the VMs with an image. With current, it leaves out the ones that
// run, or open their vault with, the build of that manifest.
func (u *upgrader) usedBy(image, current string) []string {
	var out []string
	for _, m := range u.facts.Machines {
		if m.Image == image && (current == "" || m.Manifest != "" && m.Manifest != current) {
			out = append(out, m.Name)
		}
	}
	return out
}
