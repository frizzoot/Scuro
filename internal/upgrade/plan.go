// Package upgrade works out which components of a Scuro host are out of date and
// what replaces each one: the guest kernels, the installed images, the GPU
// driver volume and the machines that still use older versions.
//
// The package reads nothing and changes nothing. The caller passes the facts
// (internal/app reads them), and Make gives the plan in the order in which
// the components must change. Components are compared by hash, release and version,
// never by date.
package upgrade

import (
	"cmp"
	"slices"
	"strings"
)

// Component is a kind of thing that scuro upgrade brings up to date, and that
// its -only flag can choose.
type Component string

const (
	Programs Component = "programs" // reported only, never changed
	Kernel   Component = "kernel"   // the CPU kernel
	Images   Component = "images"
	GPU      Component = "gpu" // the GPU kernel and the driver volume
	Machines Component = "machines"
)

// Components lists the ones that scuro upgrade can change, in order.
var Components = []Component{Kernel, Images, GPU, Machines}

// State says how an installed component compares with what is available.
type State string

const (
	Current  State = "current"
	Outdated State = "outdated"
	// Unknown: the comparison could not be made. Note says why.
	Unknown State = "unknown"
)

// Action is what scuro upgrade does with an outdated component.
type Action string

const (
	NoAction Action = "none"
	// Install selects or publishes the signed build in the Scuro package.
	Install Action = "install"
	// Rebuild builds the component on this host.
	Rebuild Action = "rebuild"
	// Restart stops a running machine and starts it with the new versions.
	Restart Action = "restart"
	// UpgradeVault makes the encrypted vault of a machine open with the new
	// versions: its key moves to the new boot.
	UpgradeVault Action = "upgrade_vault"
	// Manual: scuro upgrade does not do this. Command or Note says who does.
	Manual Action = "manual"
)

// Item is one row of the plan.
type Item struct {
	Component Component `json:"component"`
	Name      string    `json:"name"`
	// Label is the text people see for a machine.
	Label     string `json:"label,omitempty"`
	State     State  `json:"state"`
	Installed string `json:"installed,omitempty"`
	Available string `json:"available,omitempty"`
	// Reason says why the component is out of date.
	Reason string `json:"reason,omitempty"`
	Action Action `json:"action"`
	// WaitsFor names the running machines that hold this step back. They must
	// stop first, because the step would block their next start.
	WaitsFor []string `json:"waits_for,omitempty"`
	// NeedsRestart: the machine runs, so the step needs -restart.
	NeedsRestart bool   `json:"needs_restart,omitempty"`
	Command      string `json:"command,omitempty"` // for a Manual step
	// Rebuild says whether the isolated builder can make this image again.
	Rebuild *ImageRebuild `json:"rebuild,omitempty"`
	Note    string        `json:"note,omitempty"`
}

// Ready reports whether scuro upgrade does this step now.
func (i Item) Ready() bool {
	return i.State == Outdated && i.Action != Manual && i.Action != NoAction && len(i.WaitsFor) == 0 && !i.NeedsRestart
}

// Plan is the list of components, in the order in which they change.
type Plan struct {
	Items []Item
}

// Outdated counts the components that are out of date.
func (p Plan) Outdated() int {
	n := 0
	for _, i := range p.Items {
		if i.State == Outdated {
			n++
		}
	}
	return n
}

// Unknown counts the components that could not be compared.
func (p Plan) Unknown() int {
	n := 0
	for _, i := range p.Items {
		if i.State == Unknown {
			n++
		}
	}
	return n
}

// Ready lists the steps that scuro upgrade does now.
func (p Plan) Ready() []Item {
	var out []Item
	for _, i := range p.Items {
		if i.Ready() {
			out = append(out, i)
		}
	}
	return out
}

// Find returns the item of a component.
func (p Plan) Find(c Component, name string) (Item, bool) {
	for _, i := range p.Items {
		if i.Component == c && i.Name == name {
			return i, true
		}
	}
	return Item{}, false
}

// Options are the choices of the person who runs the command.
type Options struct {
	Only []Component // empty: every one
	// Image chooses one image and nothing else. The isolated builder makes an
	// image again only when it is chosen here.
	Image   string
	Restart bool // running machines may stop and start
}

func (o Options) has(p Component) bool {
	if o.Image != "" {
		return p == Images
	}
	return len(o.Only) == 0 || slices.Contains(o.Only, p)
}

// Facts is everything the plan depends on.
type Facts struct {
	Programs []Program
	CPU, GPU KernelFacts
	Driver   DriverFacts
	Images   []Image
	Machines []Machine
	// Vaults are the sealed vaults without a machine in Machines.
	Vaults []Vault
	// Agent is the identity of the guest agent of the installed programs
	// (buildinfo.Identity.Agent). Empty: unknown, so agents are not compared.
	Agent string
	// Source reports whether there is a Scuro directory that can build images.
	Source bool
}

// Program is a running Scuro service next to its installed file.
type Program struct {
	Name               string // "Router", "Helper"
	Running, Installed string
	Differs            bool
}

// Build is a signed build that the installed Scuro package brought.
type Build struct {
	Release   uint64
	Version   string // of a kernel
	SHA256    string // of a kernel
	Publisher string // key ID
	Manifest  string // digest of the manifest of an image
}

// KernelFacts is one kind of guest kernel.
type KernelFacts struct {
	Selected  bool
	Version   string
	SHA256    string
	Release   uint64
	Publisher string
	// Problem is why the selected kernel cannot be verified.
	Problem string
	// Package is the kernel in the installed Scuro package, if it has one.
	Package *Build
	// Foreign is the architecture of a kernel in the package that this host
	// cannot boot.
	Foreign string
	// Local: this user's key signed the selected kernel. Scuro: the key of the
	// Scuro releases did.
	Local, Scuro bool
	// Newer says what a new build here would change, and NewerVersion is the
	// Linux version it would have. Unchecked is why that is not known.
	Newer, NewerVersion, Unchecked string
	// Buildable: the kernel build files are installed.
	Buildable bool
	// Retained: the build directory of the selected kernel is still there. The
	// NVIDIA modules need it.
	Retained bool
}

// DriverFacts is the GPU driver volume.
type DriverFacts struct {
	// Version is the newest installed driver that fits the selected GPU kernel,
	// and Other the newest one that fits another kernel.
	Version, Other string
	// Default is the version that this Scuro builds.
	Default string
	// OldFiles: what Scuro added to the driver volume of Version is older than
	// what this Scuro adds.
	OldFiles bool
}

// Image is one installed image.
type Image struct {
	Name      string
	Release   uint64
	Manifest  string // digest of the signed manifest
	Publisher string
	// Local: this user's key signed the image. Scuro: the key of the Scuro
	// releases did.
	Local, Scuro bool
	Disk         bool   // an imported disk, which has its own kernel and system
	Problem      string // why it cannot be verified
	// KernelKind is cpu or gpu for one of Scuro's kernels, "" for a custom one.
	KernelKind, KernelVersion, KernelSHA256 string
	Agent                                   string // agent_sha256 of the manifest
	Package                                 *Build // the image in the Scuro package
	Spec                                    bool   // the Scuro directory has a spec for it
	// Rebuild is for an image from the isolated builder. It counts more than
	// Spec, which can have other packages.
	Rebuild *ImageRebuild
}

// Machine is one machine that the caller can manage.
type Machine struct {
	Name, Label, Image string
	Running            bool // or paused
	Paused             bool
	Saved              bool // it has a saved definition, so it can start again
	NoAgent            bool // an imported disk without the guest agent
	Sealed             bool // its vault opens only for the recorded boot
	// Manifest, KernelSHA256 and Driver describe the boot that runs, or the
	// boot that a sealed vault opens for. Empty: unknown, so not compared.
	Manifest, KernelSHA256 string
	// KernelKind is boot.kernel of the policy: cpu, gpu, or "" for the
	// kernel in the image.
	KernelKind string
	// Pins are the manifest digests that the policy allows (image.digests).
	// Empty: every build of the image.
	Pins []string
	// NamedDriver: the policy names one driver volume, which fits one kernel.
	NamedDriver bool
	// PicksDriver: it uses a driver volume that the host picked.
	PicksDriver bool
	// NewerDriver: a newer driver volume fits this machine's kernel and card.
	NewerDriver bool
	// Unfinished: the machine is stopped, and its vault opens for a boot that
	// has not run yet. Such a vault has two keys and cannot be backed up.
	Unfinished bool
	// Problem is why the machine cannot change when it is out of date, such as
	// a missing boot record of its vault.
	Problem string
}

// Vault is a vault that opens only for one build of Image, and that no saved
// machine uses.
type Vault struct {
	Name, Image string
}

// blocked says why a running machine cannot stop and use new versions, or "".
func (m Machine) blocked() string {
	switch {
	case m.Problem != "":
		return m.Problem
	case m.Unfinished:
		return "The last upgrade of its vault is not finished. Start this VM once, then stop it"
	case !m.Saved:
		return "This VM is not saved. Create it again to use the new versions"
	case m.Paused:
		return "This VM is paused. Resume it or stop it first"
	}
	return ""
}

// Make works out the plan.
func Make(f Facts, o Options) Plan {
	b := builder{f: f, o: o}
	b.programs()
	b.cpu()
	b.gpu()
	b.images()
	// Report the images before the GPU, in the order in which they change.
	b.items = append(b.items, b.gpuItems...)
	b.machines()
	return Plan{Items: b.items}
}

type builder struct {
	f        Facts
	o        Options
	items    []Item
	gpuItems []Item
	// kernels, imagesChange and newDriver record what this run replaces, so
	// the components that depend on them follow. kernels has the hash of each
	// new kernel, or "" before it is built.
	kernels      map[string]string
	imagesChange map[string]bool
	newDriver    bool
}

func (b *builder) add(i Item) { b.items = append(b.items, settled(i)) }

// settled gives an item that needs nothing the action "none".
func settled(i Item) Item {
	if i.State != Outdated || i.Action == "" {
		i.Action = NoAction
	}
	return i
}

// replaces records that this run selects a new kernel.
func (b *builder) replaces(kind string, i Item, k KernelFacts) {
	if b.kernels == nil {
		b.kernels = map[string]string{}
	}
	b.kernels[kind] = ""
	if i.Action == Install {
		b.kernels[kind] = k.Package.SHA256
	}
}

// newKernel reports whether this run replaces the kernel of kind by another one
// than have.
func (b *builder) newKernel(kind, have string) bool {
	sum, ok := b.kernels[kind]
	return ok && (sum == "" || sum != have)
}

func (b *builder) programs() {
	for _, p := range b.f.Programs {
		i := Item{Component: Programs, Name: p.Name, State: Current, Installed: p.Running, Available: p.Installed}
		if p.Differs {
			i.State, i.Action = Outdated, Manual
			i.Reason = "The installed version is not running yet"
			i.Note = "Stop the VMs, then restart the Scuro services"
			i.Command = "sudo systemctl restart scuro-helper.service scuro.service"
		}
		b.add(i)
	}
}

// kernel judges one kernel. A kernel stays with the publisher that signed it:
// a newer release in the package replaces a kernel from the same publisher, and
// a kernel that was built here is built again. A kernel from the Scuro releases
// is built here only when there is no package to take it from.
func kernel(kind string, k KernelFacts) Item {
	i := Item{Component: Kernel, Name: kind, State: Current, Installed: k.Version}
	packaged := k.Package != nil && k.Package.Publisher == k.Publisher
	switch {
	case k.Problem != "":
		i.State, i.Note = Unknown, "The selected kernel cannot be verified: "+k.Problem
		i.Command = "scuro kernel ls -details"
	case !k.Selected && k.Package != nil:
		i.State, i.Action, i.Available = Outdated, Install, k.Package.Version
		i.Reason = "No kernel is selected"
	case !k.Selected:
		i.State, i.Action, i.Available = Outdated, Rebuild, k.NewerVersion
		i.Reason = "No kernel is selected"
	case packaged && k.Package.Release > k.Release:
		i.State, i.Action, i.Available = Outdated, Install, k.Package.Version
		i.Reason = "The Scuro package has a newer release"
	case packaged:
	case k.Newer != "" && !k.Local && !k.Scuro:
		i.State, i.Action, i.Available = Outdated, Manual, k.NewerVersion
		i.Reason = k.Newer
		i.Note = "Get the new release from the publisher of this kernel"
	case k.Newer != "":
		i.State, i.Action, i.Available = Outdated, Rebuild, k.NewerVersion
		i.Reason = k.Newer
	case k.Unchecked != "":
		i.State, i.Note = Unknown, k.Unchecked
	}
	if i.Action == Rebuild && !k.Buildable {
		i.Action, i.Note = Manual, "The kernel build files are not installed. Install Scuro again"
	}
	if i.Note == "" && k.Package == nil && k.Foreign != "" {
		i.Note = "The kernel in the Scuro package is for " + k.Foreign + ", so this host cannot use it"
	}
	return i
}

func (b *builder) cpu() {
	if !b.o.has(Kernel) {
		return
	}
	i := kernel("cpu", b.f.CPU)
	b.add(i)
	if i.Ready() {
		b.replaces("cpu", i, b.f.CPU)
	}
}

// gpu judges the GPU kernel and the driver volume. A host without a GPU kernel
// has no GPU to upgrade.
func (b *builder) gpu() {
	k, d := b.f.GPU, b.f.Driver
	// The driver volume is built here, from the build directory of the kernel. A
	// kernel from a package has none.
	k.Package = nil
	if !b.o.has(GPU) || !k.Selected && k.Problem == "" {
		return
	}
	ki := kernel("gpu", k)
	ki.Component = GPU
	di := Item{Component: GPU, Name: "driver", State: Current, Installed: d.Version, Available: newest(d.Version, d.Default)}
	if di.Installed == "" {
		di.Installed = d.Other
		di.Available = newest(d.Other, d.Default)
	}
	switch {
	case k.Problem != "":
		di.State, di.Note = Unknown, "Upgrade the GPU kernel first"
	case ki.Ready():
		di.State, di.Reason = Outdated, "The driver must match the new GPU kernel"
	case d.Version == "":
		di.State, di.Reason = Outdated, "No installed driver fits the selected GPU kernel"
	case VersionLess(d.Version, d.Default):
		di.State, di.Reason = Outdated, "This version of Scuro uses a newer driver"
	case d.OldFiles:
		di.State, di.Reason = Outdated, "This version of Scuro adds newer files to the driver volume"
	}
	if di.State == Outdated {
		di.Action = Rebuild
		if ki.State != Outdated && !k.Retained {
			// The modules need the build directory of the kernel they are for.
			ki.State, ki.Action, ki.Note = Outdated, Rebuild, ""
			ki.Available = cmp.Or(k.NewerVersion, k.Version)
			ki.Reason = "A driver build needs the build directory of this kernel, which is gone"
			if !k.Buildable {
				ki.Action, ki.Note = Manual, "The kernel build files are not installed. Install Scuro again"
			}
		}
		if ki.State == Outdated && !ki.Ready() {
			di.Action, di.Note = Manual, "Upgrade the GPU kernel first"
		}
	}
	var named []string
	for _, m := range b.f.Machines {
		if m.NamedDriver {
			named = append(named, m.Name)
		}
	}
	if ki.Ready() && len(named) > 0 {
		// Their driver volume does not fit another kernel.
		note := "The policy of " + strings.Join(named, ", ") + " names the driver for the old kernel. Set gpu.driver to auto"
		ki.Action, ki.Note, di.Action, di.Note = Manual, note, Manual, "Upgrade the GPU kernel first"
	}
	if ki.Ready() {
		b.replaces("gpu", ki, k)
	}
	b.newDriver = di.Ready()
	b.gpuItems = append(b.gpuItems, settled(ki), settled(di))
}

func (b *builder) images() {
	if !b.o.has(Images) {
		return
	}
	b.imagesChange = map[string]bool{}
	for _, im := range b.f.Images {
		if b.o.Image != "" && im.Name != b.o.Image {
			continue
		}
		i := b.image(im)
		if names := b.pinned(im); i.State == Outdated && i.Action != Manual && len(names) > 0 {
			i.Action, i.Note = Manual, "The policy of "+strings.Join(names, ", ")+" allows only this build. "+pinHint(im)
		}
		if i.State == Outdated && i.Action != Manual {
			if i.WaitsFor = b.sealedAndRunning(im.Name); len(i.WaitsFor) == 0 {
				i.Note = b.leftSealed(im.Name)
			}
		}
		b.add(i)
		if i.Ready() {
			b.imagesChange[im.Name] = true
		}
	}
}

// sealedAndRunning lists the machines whose vault opens only for the present
// build of image, that run now, and that this run does not stop. A newer
// release blocks their next start until the vault moves, and the vault can move
// only while they are stopped.
func (b *builder) sealedAndRunning(image string) []string {
	stops := b.o.Restart && b.o.has(Machines)
	var out []string
	for _, m := range b.f.Machines {
		if m.Image == image && m.Sealed && m.Running && (!stops || m.blocked() != "") {
			out = append(out, m.Name)
		}
	}
	return out
}

// leftSealed says which vaults still open only for the present build of image
// after this run, or "".
func (b *builder) leftSealed(image string) string {
	var out, unfinished, alone []string
	for _, v := range b.f.Vaults {
		if v.Image == image {
			alone = append(alone, v.Name)
		}
	}
	for _, m := range b.f.Machines {
		switch {
		case m.Image != image || !m.Sealed:
		case m.Unfinished && m.Problem == "" && !b.replaced(m):
			unfinished = append(unfinished, m.Name)
		case !b.o.has(Machines) || m.Problem != "" || m.Unfinished:
			out = append(out, m.Name)
		}
	}
	var notes []string
	if len(unfinished) > 0 {
		notes = append(notes, "The last vault upgrade of "+listed(unfinished)+" is not finished. Start and stop each one first, or run scuro vault upgrade for it after this upgrade")
	}
	if len(out) > 0 {
		notes = append(notes, "This upgrade skips the vaults of "+listed(out)+". Run scuro vault upgrade for each one before its next start")
	}
	if len(alone) > 0 {
		notes = append(notes, "This upgrade skips the vaults of "+listed(alone)+", which have no saved VM. Before you use one, run scuro vault upgrade -policy FILE NAME")
	}
	return strings.Join(notes, ". ")
}

// replaced reports whether the image has another build than the one that the
// vault of m opens for. A newer build can keep m from starting.
func (b *builder) replaced(m Machine) bool {
	im, known := b.imageOf(m.Image)
	return known && m.Manifest != "" && im.Manifest != "" && m.Manifest != im.Manifest
}

func (b *builder) image(im Image) Item {
	i := Item{Component: Images, Name: im.Name, State: Current, Installed: release(im.Release), Rebuild: im.Rebuild}
	switch {
	case im.Disk:
		i.State, i.Note = Unknown, "An imported disk has its own system. Upgrade it inside the VM"
		return i
	case im.Problem != "":
		i.State, i.Note, i.Command = Unknown, "The image cannot be verified: "+im.Problem, "scuro image check "+im.Name
		return i
	case im.Package != nil && im.Package.Publisher == im.Publisher:
		i.Available = release(im.Package.Release)
		if im.Package.Release > im.Release {
			i.State, i.Action, i.Reason = Outdated, Install, "The Scuro package has a newer release"
		}
		return i
	}
	i.Reason = b.imageReason(im)
	if im.Rebuild != nil && im.Rebuild.NewPackages && b.o.Image == im.Name {
		i.Reason = strings.TrimPrefix(i.Reason+". A newer package archive is available", ". ")
	}
	if i.Reason == "" {
		return i
	}
	i.State = Outdated
	switch {
	case !im.Local && !im.Scuro:
		i.Action, i.Note = Manual, "Another publisher signed this image. Get the new version from there"
		i.Command = "scuro image update USER@HOST " + im.Name
	case im.Rebuild != nil:
		why := strings.Join(im.Rebuild.Problems, ". ")
		switch {
		case im.Rebuild.State == Blocked:
			i.Action, i.Note = Manual, why
		case b.o.Image == im.Name:
			i.Action, i.Available = Rebuild, "New Build" // Rebuild has the problems
		case im.Rebuild.State == NeedsReview:
			i.Action, i.Note = Manual, why+". After a review, the isolated builder can build it again"
			i.Command = "scuro upgrade -image " + im.Name
		default:
			i.Action, i.Note = Manual, "The isolated builder can build it again from its saved recipe"
			i.Command = "scuro upgrade -image " + im.Name
		}
		if im.Spec && i.Action == Manual {
			i.Note += ". To use the build file in the Scuro directory instead, add -image " + im.Name + " -root DIR"
		}
	case !b.f.Source:
		i.Action, i.Note = Manual, "Import an imported image again. To build one, run scuro upgrade in the Scuro directory, or add -root DIR"
	case !im.Spec:
		i.Action, i.Note = Manual, "The Scuro directory has no build file for this image. Build it again with the same command as before"
	default:
		i.Action, i.Available = Rebuild, "New Build"
	}
	return i
}

// pinHint says how a policy with image.digests can go on to the new build.
func pinHint(im Image) string {
	if im.Package != nil && im.Package.Publisher == im.Publisher && im.Package.Manifest != "" {
		return "Add " + im.Package.Manifest + " to image.digests"
	}
	return "To go on, remove image.digests from it"
}

// pinned lists the machines whose policy allows only the installed build of
// the image. They could not start with a new one.
func (b *builder) pinned(im Image) []string {
	var out []string
	for _, m := range b.f.Machines {
		if im.Package != nil && im.Package.Manifest != "" && slices.Contains(m.Pins, im.Package.Manifest) {
			continue
		}
		if m.Image == im.Name && slices.Contains(m.Pins, im.Manifest) {
			out = append(out, m.Name)
		}
	}
	return out
}

// imageReason says why an image is out of date, or "".
func (b *builder) imageReason(im Image) string {
	var why []string
	if _, changes := b.kernels[im.KernelKind]; changes {
		if b.newKernel(im.KernelKind, im.KernelSHA256) {
			why = append(why, strings.ToUpper(im.KernelKind)+" kernel")
		}
	} else if k, ok := b.kernelOf(im.KernelKind); ok {
		// An unknown kernel, the same one, or a newer one in the image is fine.
		if k.SHA256 != "" && im.KernelSHA256 != k.SHA256 && !VersionLess(k.Version, im.KernelVersion) {
			why = append(why, strings.ToUpper(im.KernelKind)+" kernel")
		}
	}
	if b.f.Agent != "" && im.Agent != b.f.Agent {
		why = append(why, "guest agent")
	}
	if len(why) == 0 {
		return ""
	}
	return "Contains an outdated " + listed(why)
}

func (b *builder) kernelOf(kind string) (KernelFacts, bool) {
	switch kind {
	case "cpu":
		return b.f.CPU, b.f.CPU.Selected
	case "gpu":
		return b.f.GPU, b.f.GPU.Selected
	}
	return KernelFacts{}, false
}

func (b *builder) machines() {
	if !b.o.has(Machines) {
		return
	}
	for _, m := range b.f.Machines {
		if m.NoAgent {
			continue
		}
		b.add(b.machine(m))
	}
}

func (b *builder) machine(m Machine) Item {
	i := Item{Component: Machines, Name: m.Name, Label: m.Label, State: Current}
	// A stopped machine without a sealed vault uses the new versions on its
	// next start.
	if !m.Running && !m.Sealed {
		return i
	}
	_, known := b.imageOf(m.Image)
	var why []string
	if known && b.imagesChange[m.Image] || b.replaced(m) {
		why = append(why, m.Image+" image")
	}
	if k, ok := b.kernelOf(m.KernelKind); ok {
		if _, changes := b.kernels[m.KernelKind]; changes {
			if b.newKernel(m.KernelKind, m.KernelSHA256) {
				why = append(why, strings.ToUpper(m.KernelKind)+" kernel")
			}
		} else if m.KernelSHA256 != "" && k.SHA256 != "" && m.KernelSHA256 != k.SHA256 {
			why = append(why, strings.ToUpper(m.KernelKind)+" kernel")
		}
	}
	if _, changes := b.kernels["gpu"]; !changes && (m.NewerDriver || m.PicksDriver && b.newDriver) {
		why = append(why, "GPU driver")
	}
	if len(why) == 0 {
		return i
	}
	i.State = Outdated
	i.Reason = "Uses an outdated " + listed(why)
	switch {
	case m.Unfinished && m.Problem == "" && b.replaced(m):
		i.Action, i.Note, i.Command = Manual, "The last upgrade of its vault is not finished, and its image has a newer build", "scuro vault upgrade "+m.Name
	case m.blocked() != "":
		i.Action, i.Note = Manual, m.blocked()
	case m.Sealed:
		i.Action = UpgradeVault
	default:
		i.Action = Restart
	}
	i.NeedsRestart = i.Action != Manual && m.Running && !b.o.Restart
	return i
}

// listed joins names for a sentence: "a", "a and b", "a, b and c".
func listed(names []string) string {
	last := len(names) - 1
	if last < 1 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:last], ", ") + " and " + names[last]
}

func (b *builder) imageOf(name string) (Image, bool) {
	for _, im := range b.f.Images {
		if im.Name == name {
			return im, !im.Disk
		}
	}
	return Image{}, false
}
