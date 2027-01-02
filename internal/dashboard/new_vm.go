package dashboard

import (
	"bytes"
	"fmt"
	"math"
	"os"
	"slices"
	"strings"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// New VM (n on Machines): one screen that composes the VM's policy as it is
// filled in. It opens filled in (see new_vm_groups.go). Each row is a
// setting; Enter changes it. The image's needs (a vault, a scratch disk, its
// software sources, ssh from this host) are filled in when it is chosen.
// Under the rows, the policy reads as it will run, in the plain words of the
// policy page. Save Stopped saves the VM, Create and Start also starts it
// and Create and Connect then logs in; nothing is saved before. A template (an existing policy
// file) only seeds the rows and keeps its other rules (routes, services,
// secrets). Every other way to make a VM from a policy file or an image (r on
// a policy or an image) opens this screen with them filled in.

// nvForm is what the New VM screen holds.
type nvForm struct {
	label             string // the name people see
	labelAuto         bool   // label was suggested by the form, not typed in
	host              string // the hostname typed in, when hostManual
	hostManual        bool   // false: the hostname is made from the label
	autoHost          string // the hostname made from the label when it was given
	project           string // the project file the VM joins; "" for none
	projectName       string
	image             string       // "" until chosen
	imageFromTemplate bool         // image is the template's or the default, not chosen on the form
	tmpl              *app.PolFile // snapshot of the chosen policy; nil is blank
	autoPolicy        bool
	awaitImagePolicy  bool
	policyProblem     string
	vcpus             int
	memMiB            int
	cpuSet, memSet    bool // vCPUs or Memory was chosen on the form
	vaultMiB          int
	reuseVault        bool
	scratch           int    // MiB
	internet          string // an app.NetworkChoices ID, or "template"
	internetSet       bool   // Internet was chosen on the form
	allow             []string
	sources           bool // the Image Sources row's choice, when sourcesSet
	sourcesSet        bool
	login             bool
	loginSet          bool
	gpu               []string // PCI functions passed through (nil: none)
	gpuCard           string   // gpu.card from the template; replaces gpu
	gpuLabel          string
	save              bool   // also export the policy as HOSTNAME.json
	wantImage         string // the image to choose once the images are read
	wantFromTemplate  bool   // wantImage is the template's image or the default
	sel               int
	top               int
	review            bool
	compare           bool // the review compares the personal copy with the installed policy
	reviewTop         int
	capacity          *helperipc.StartPlan
	checked           string       // what capacity was checked for (nvCheckKey); "" unchecked
	checkedShort      bool         // that check found a shortfall
	shortBy           []string     // the shortfall that check measured
	keysAt            time.Time    // when hasKeys was read
	hasKeys           bool         // ~/.ssh offered a login key at keysAt
	open              map[int]bool // the groups opened with Enter
	act               rune         // the key of the selected action, or 0: the first one
	actX              [][2]int     // the columns of each action, as last drawn
	lines             []int        // the item on each line of the form, -1 for none, as last drawn
	scan              bool         // read the policy files once the images are read
	sshAt             time.Time    // when sshOK was read
	sshOK             bool         // the ssh client was installed at sshAt
	// approved is the personal policy (path and text) that was chosen in
	// place of the installed one: any other text needs a new choice.
	approved string
}

// loginKeys reads the keys a new VM would take for login. Tests replace it.
var loginKeys = app.LoginKeys

// nvHasLoginKey reports whether ~/.ssh has a key the VM can take. The form
// is drawn many times a second, so the answer is read again at most every
// two seconds: a key made in another terminal shows up without a restart.
func (m *dashModel) nvHasLoginKey() bool {
	if time.Since(m.nv.keysAt) > 2*time.Second {
		m.nv.keysAt, m.nv.hasKeys = m.clockNow(), len(loginKeys()) > 0
	}
	return m.nv.hasKeys
}

// nvKeepsVault reports whether the VM gets the vault of an earlier VM. Its
// installed system has the login keys of its first start, so the VM can start
// without a key on this host.
func (m *dashModel) nvKeepsVault() bool { return m.nv.reuseVault && m.nv.vaultMiB > 0 }

// nvVaultKeys is the note for such a VM on a host without a key.
const nvVaultKeys = "No SSH key in ~/.ssh. SSH works only with a key that the vault accepts"

// nvVaultLogin reports whether nvVaultKeys applies: the login over SSH
// probably fails, although the VM and its vault work.
func (m *dashModel) nvVaultLogin() bool {
	im, ok := m.nvImageInfo()
	return ok && im.NeedsLogin && m.nvHostLogin() && m.nvKeepsVault() && !m.nvHasLoginKey()
}

// nvSourcesOnly is the Internet choice of the image's sources alone.
const nvSourcesOnly = "image-sources"

// The rows of the form, in order.
const (
	nvLabel = iota
	nvHostname
	nvProject
	nvImage
	nvTemplate
	nvCPU
	nvMemory
	nvVault
	nvReuseVault
	nvScratch
	nvInternet
	nvSources
	nvLogin
	nvGPU
	nvExport
	nvSettings
	nvCapacity
	nvSave
	nvStart
	nvRows
)

var nvLabels = [nvRows]string{"Label", "Hostname", "Project", "Image", "Start From", "vCPUs", "Memory", "Vault", "Reuse Vault", "Scratch", "Internet", "Package Sources", "Host SSH", "GPU", "Export File", "Settings", "Capacity", "Save Stopped", "Create and Start"}

var (
	nvCPUs         = []int{1, 2, 4, 8, 16}
	nvMemories     = []int{512, 1 << 10, 2 << 10, 4 << 10, 8 << 10, 16 << 10, 32 << 10}
	nvScratchSizes = []int{0, 128, 1 << 10, 4 << 10, 16 << 10}
)

// newVM opens the New VM screen with the defaults, and reads the images,
// cards and policy files it offers.
func (m *dashModel) newVM() *app.DashAction {
	a := m.openNewVM("", "", modeList)
	m.nvPrefillImage()
	return a
}

// newVMIn opens the New VM screen for a VM that joins a project.
func (m *dashModel) newVMIn(path, name string) *app.DashAction {
	a := m.openNewVM(path, name, modeView)
	m.nvPrefillImage()
	return a
}

func (m *dashModel) openNewVM(project, projectName string, back dashMode) *app.DashAction {
	if !m.mayChange() {
		return nil
	}
	m.runBack = back
	// Filled in at once: the default image, chosen once the images are
	// read, and a free label made from it. Every value can be changed. The
	// default image is not a choice: a template chosen later replaces it.
	m.nv = nvForm{vcpus: 2, memMiB: 2 << 10, internet: "none", project: project, projectName: projectName,
		labelAuto: true, wantImage: nvDefaultImage, wantFromTemplate: true, sel: nvActions, scan: true}
	m.mode = modeLaunch
	m.nvAutoLabel(nvDefaultImage)
	return &app.DashAction{Req: helperipc.Request{Op: opStorage}, Local: true}
}

// newVMFromPolicy opens New VM with the policy file f as its template, and
// the image the policy names (image.name, else the image named like the
// policy) when it is installed. back is the screen that Cancel returns to.
func (m *dashModel) newVMFromPolicy(f app.PolFile, back dashMode) *app.DashAction {
	if f.Pol == nil {
		m.say("This file has problems. Fix them first", true)
		return nil
	}
	a := m.openNewVM("", "", back)
	if a == nil {
		return nil
	}
	m.setNVTemplate(&f)
	m.nvTemplateImage()
	return a
}

// newVMFromImage opens New VM with the selected image of the Assets screen,
// and the policy named like it when there is one.
func (m *dashModel) newVMFromImage() *app.DashAction {
	if m.stor == nil || m.stSel[stImages] >= len(m.stor.Images) {
		m.say("Select an image for the new VM", true)
		return nil
	}
	im := m.stor.Images[m.stSel[stImages]]
	if im.Error != "" {
		m.say("Image "+term.Clean(im.Name)+" cannot start: "+strings.ToLower(term.Clean(shortReason(im.Error))), true)
		return nil
	}
	a := m.openNewVM("", "", modeStorage)
	if a == nil {
		return nil
	}
	m.nv.wantImage = im.Name
	m.nvPrefillImage()
	return a
}

// nvTemplateImage takes the image of the template just chosen: the one its
// image.name names, else the image named like the policy. An image chosen on
// the form stays, and the Image row says it replaces the template's.
func (m *dashModel) nvTemplateImage() {
	f := &m.nv
	if f.tmpl == nil || (f.image != "" && !f.imageFromTemplate) {
		return
	}
	if f.imageFromTemplate {
		f.image, f.imageFromTemplate = "", false // an earlier template's
	}
	f.wantImage, f.wantFromTemplate = f.tmpl.Pol.ImageName(), true
	m.nvPrefillImage()
}

// nvPrefillImage chooses the image a shortcut or a template asked for, once
// the images are known. An image that is not installed, or cannot start, is
// left for the user to choose; when the template names it, the form says so.
func (m *dashModel) nvPrefillImage() {
	f := &m.nv
	if f.wantImage == "" || m.stor == nil {
		return
	}
	want, fromTemplate := f.wantImage, f.wantFromTemplate
	f.wantImage, f.wantFromTemplate = "", false
	im, ok := m.nvFindImage(want)
	if ok && im.Error == "" {
		if f.image == "" {
			m.nvChooseImage(im)
			f.imageFromTemplate = fromTemplate
		}
		return
	}
	why := "is not installed"
	if ok {
		why = "cannot start: " + strings.ToLower(term.Clean(shortReason(im.Error)))
	}
	switch {
	case fromTemplate && f.tmpl != nil && f.tmpl.Pol.Image.Name == want:
		f.sel = nvImage
		m.say("The template names the image "+term.Clean(want)+", which "+why+". Choose an image", true)
	case want == nvDefaultImage && f.image == "":
		// Never another image in its place: the person chooses.
		f.sel = nvImage
		m.say("The "+nvDefaultImage+" image "+why+". Install it, or choose another image", true)
	}
}

// askNVLabel asks for the VM's label, returning to the form.
func (m *dashModel) askNVLabel(prefill string) {
	m.askText("Label of the new VM:", modeLaunch, func(label string) *app.DashAction {
		switch {
		case label == "":
			// The label stays as it is.
		case policy.CheckLabel(label) != nil:
			m.say(term.Sentence(term.Clean(policy.CheckLabel(label).Error())), true)
			m.askNVLabel(label)
		default:
			before := m.nvHost()
			m.nv.label, m.nv.labelAuto = label, false
			m.nv.autoHost = m.nvSuggest()
			if m.nvHost() != before {
				m.nv.reuseVault = false
			}
			if m.nv.sel == nvLabel && m.nv.image == "" {
				m.nv.sel = nvImage
			}
		}
		return &app.DashAction{Req: helperipc.Request{Op: opPolicyScan}, Local: true}
	})
	m.text.buf = []rune(prefill)
}

// askNVHostname asks for a hostname of the user's own. An empty answer goes
// back to the one made from the label.
func (m *dashModel) askNVHostname(prefill string) {
	m.askText("Hostname, or nothing to make it from the label:", modeLaunch, func(name string) *app.DashAction {
		before := m.nvHost()
		switch {
		case name == "":
			m.nv.host, m.nv.hostManual, m.nv.autoHost = "", false, m.nvSuggest()
		case !policy.ValidName(name):
			m.say("A hostname has 1 to 63 characters: a-z, 0-9 and '-', starting with a letter", true)
			m.askNVHostname(name)
		case name == policy.PeerHost:
			m.say("The hostname "+policy.PeerHost+" names this machine. Choose another hostname", true)
			m.askNVHostname(name)
		case m.nameTaken(name):
			m.say("A VM with the hostname "+term.Clean(name)+" exists. Choose another hostname", true)
			m.askNVHostname(name)
		default:
			m.nv.host, m.nv.hostManual = name, true
		}
		if m.nvHost() != before {
			m.nv.reuseVault = false
		}
		return nil
	})
	m.text.buf = []rune(prefill)
}

// nvHost is the new VM's hostname: the one typed in, or the one made from
// the label when it was given. A refresh never changes it: when another VM
// takes it meanwhile, the form says so and waits for a new choice. The
// daemon checks it again when the VM is saved, and refuses it if it was
// taken since, never choosing another.
func (m *dashModel) nvHost() string {
	if m.nv.hostManual {
		return m.nv.host
	}
	return m.nv.autoHost
}

// nvSuggest is the first hostname made from the label that no VM, saved
// VM, vault or imported disk uses.
func (m *dashModel) nvSuggest() string {
	if m.nv.label == "" {
		return ""
	}
	for n := 1; n <= 200; n++ {
		if c := policy.HostnameCandidate(m.nv.label, n); !m.nvHostTaken(c) {
			return c
		}
	}
	return ""
}

func (m *dashModel) nvHostTaken(name string) bool {
	return m.nameTaken(name) || m.keptStorage(name) != ""
}

// nvAutoStale reports whether the hostname made from the label was taken
// after it was shown.
func (m *dashModel) nvAutoStale() bool {
	return !m.nv.hostManual && m.nv.autoHost != "" && m.nvHostTaken(m.nv.autoHost)
}

// keptStorage names the kind of storage an earlier VM left under name:
// "vault", "disk" or "".
func (m *dashModel) keptStorage(name string) string {
	if m.stor == nil {
		return ""
	}
	for _, v := range m.stor.Vaults {
		if v.Name == name {
			return "vault"
		}
	}
	for _, d := range m.stor.Disks {
		if d.Name == name {
			return "disk"
		}
	}
	return ""
}

// nvShown reports whether the form shows row r. Reuse Vault appears
// only when a vault of an earlier VM uses the chosen name, or while the vault
// list is not known. Image Sources appears for an image that installs from
// the network.
func (m *dashModel) nvShown(r int) bool {
	switch {
	case r >= nvRows:
		return true // the groups and the action line
	case r == nvSave || r == nvStart:
		return false // the action line holds them
	case r == nvSources:
		im, ok := m.nvImageInfo()
		return ok && len(im.NeedsSources) > 0
	case r != nvReuseVault || m.nv.reuseVault || m.stor == nil:
		return true
	}
	return m.keptStorage(m.nvHost()) == "vault"
}

// nvVisible lists the items the form shows, in order: its rows, its groups
// with the settings of each open one, and the action line.
func (m *dashModel) nvVisible() []int {
	var items []int
	for _, it := range nvTopItems {
		if !m.nvShown(it) {
			continue
		}
		items = append(items, it)
		if nvIsGroup(it) && m.nvOpen(it) {
			for _, r := range nvGroupRows[it] {
				if m.nvShown(r) {
					items = append(items, r)
				}
			}
		}
	}
	return items
}

// nvImageInfo is the chosen image as last listed.
func (m *dashModel) nvImageInfo() (helperipc.ImageInfo, bool) {
	return m.nvFindImage(m.nv.image)
}

func (m *dashModel) nvFindImage(name string) (helperipc.ImageInfo, bool) {
	if m.stor != nil {
		for _, im := range m.stor.Images {
			if im.Name == name {
				return im, true
			}
		}
	}
	return helperipc.ImageInfo{}, false
}

// setNVTemplate takes a snapshot so a policy refresh cannot substitute a
// different file or silently change the rules shown on the form.
func (m *dashModel) setNVTemplate(file *app.PolFile) {
	f := &m.nv
	f.tmpl, f.autoPolicy, f.awaitImagePolicy = nil, false, false
	f.policyProblem = ""
	f.vcpus, f.memMiB, f.vaultMiB, f.scratch = 2, 2<<10, 0, 0
	f.internet, f.allow, f.internetSet = "none", nil, false
	f.sourcesSet, f.loginSet = false, false
	f.gpu, f.gpuCard, f.gpuLabel = nil, "", ""
	if file != nil {
		snapshot := *file
		snapshot.Text = slices.Clone(file.Text)
		f.tmpl = &snapshot
		t := file.Pol
		f.vcpus, f.memMiB = t.Resources.VCPUs, t.Resources.MemoryMiB
		f.vaultMiB, f.scratch = t.Resources.VaultMiB, t.Resources.ScratchMiB
		f.internet = "template"
		f.gpu = slices.Clone(t.GPU.Devices)
		f.gpuLabel = strings.Join(f.gpu, ", ")
		if f.gpuCard = t.GPU.Card; f.gpuCard != "" {
			f.gpuLabel = "Card " + f.gpuCard
		}
	}
	if im, ok := m.nvImageInfo(); ok {
		m.nvImageStorage(im)
	}
}

// nvImageDefaults starts the form from the policy named after the image,
// using the same directory precedence as scuro create -from NAME.
func (m *dashModel) nvImageDefaults() {
	f := &m.nv
	im, ok := m.nvImageInfo()
	if !ok || im.Boot == "disk" || f.tmpl != nil {
		return
	}
	f.policyProblem = ""
	// A file beyond the scan limit may win CLI lookup without appearing in
	// the dashboard. Never substitute a lower-priority policy.
	path, _ := app.FindPolicy(im.Name, app.PolicyDirs())
	for i := range m.polFiles {
		pf := &m.polFiles[i]
		if pf.File != im.Name+".json" || (path != "" && pf.Path != path) {
			continue
		}
		if pf.Pol == nil || pf.Pol.Name != im.Name {
			f.policyProblem = "Check " + term.Clean(pf.Path) + " or choose another template"
			return
		}
		m.setNVTemplate(pf)
		f.autoPolicy = true
		return
	}
	if path != "" && m.polLoaded {
		f.policyProblem = "Template outside the policy list: " + term.Clean(path) + ". Choose a template"
	}
}

func (m *dashModel) nvImageStorage(im helperipc.ImageInfo) {
	f := &m.nv
	if im.NeedsVault && f.vaultMiB == 0 {
		f.vaultMiB = neededVaultMiB
	}
	if im.NeedsScratch && f.scratch == 0 {
		f.scratch = neededScratchMiB
	}
}

// nvHostLogin reports whether the VM takes ssh from this host: as set on
// the Host SSH row, else as the template has it. Only a blank form turns it
// on by itself, for an image that makes a login.
func (m *dashModel) nvHostLogin() bool {
	f := m.nv
	switch {
	case f.loginSet:
		return f.login
	case f.tmpl != nil:
		return slices.ContainsFunc(f.tmpl.Pol.Network.Listen, app.HostSSH)
	}
	im, _ := m.nvImageInfo()
	return im.NeedsLogin
}

// nvAddSources reports whether the policy gets read-only HTTPS access to
// the image's install sources: as set on the Image Sources row, else only
// on a blank form whose Internet setting was not chosen. A template or an
// Internet choice is kept as it is until the row says otherwise.
func (m *dashModel) nvAddSources() bool {
	f := m.nv
	if f.sourcesSet {
		return f.sources
	}
	return f.tmpl == nil && !f.internetSet
}

// nvMissingSources lists the install sources of the image that the policy
// reaches only through the Image Sources row.
func (m *dashModel) nvMissingSources() []string {
	im, ok := m.nvImageInfo()
	if !ok || len(im.NeedsSources) == 0 {
		return nil
	}
	p, _, err := m.composeWith(false)
	if err != nil {
		return nil
	}
	var missing []string
	for _, h := range im.NeedsSources {
		if !app.CoversSource(p, h) {
			missing = append(missing, h)
		}
	}
	return missing
}

// nvAddedSources lists the install sources that the Image Sources row adds
// to the policy.
func (m *dashModel) nvAddedSources() []string {
	if !m.nvAddSources() {
		return nil
	}
	return m.nvMissingSources()
}

// nvNeedsWarning says which need of the image the policy leaves out, when
// the choices on the form leave one out ("" when none). The VM can still be
// saved: the same policy is accepted from scuro create.
func (m *dashModel) nvNeedsWarning() string {
	im, ok := m.nvImageInfo()
	if !ok {
		return ""
	}
	if missing := m.nvMissingSources(); len(missing) > 0 && !m.nvAddSources() {
		return "The image installs from " + strings.Join(missing, ", ") + ", which the policy does not reach. See Package Sources"
	}
	if im.NeedsLogin && !m.nvHostLogin() {
		return "The image makes a login for SSH, and Host SSH is Off"
	}
	return ""
}

// The shipped Debian machine uses the managed GPU kernel and a separate
// driver volume. Images with a built-in driver keep their own kernel.
func (m *dashModel) nvDebianGPU() bool {
	im, ok := m.nvImageInfo()
	return ok && im.Name == "debian" && im.Boot != "disk" && im.NeedsVault
}

// compose is the policy the form describes, under the VM's hostname.
func (m *dashModel) compose() (*policy.Policy, []byte, error) {
	return m.composeWith(m.nvAddSources())
}

// composeWith is compose, with or without the rules the Image Sources row
// adds.
func (m *dashModel) composeWith(sources bool) (*policy.Policy, []byte, error) {
	f := m.nv
	name := m.nvHost()
	if name == "" {
		name = "new-vm"
	}
	var p *policy.Policy
	if f.tmpl != nil {
		var err error
		p, err = policy.Parse(f.tmpl.Text)
		if err != nil {
			return nil, nil, err
		}
	} else {
		p = &policy.Policy{Version: policy.Version, Image: policy.Image{MinTier: policy.TierNative}, GPU: policy.GPU{Mode: policy.GPUNone}}
	}
	p.Name = name
	// The VM's policy names the image it boots, so an exported copy makes
	// the same VM again.
	if f.image != "" {
		p.Image.Name = f.image
	}
	p.Resources.VCPUs, p.Resources.MemoryMiB = f.vcpus, f.memMiB
	p.Resources.VaultMiB, p.Resources.ScratchMiB = f.vaultMiB, f.scratch
	if f.internet != "template" {
		preset, err := app.ChoicePolicy(name, f.internet, f.allow, 1, 512, 0)
		if err != nil {
			return nil, nil, err
		}
		p.Network.Egress = preset.Network.Egress
	}
	if im, ok := m.nvImageInfo(); ok && sources {
		for _, h := range im.NeedsSources {
			if !app.CoversSource(p, h) {
				app.AddSource(p, h)
			}
		}
	}
	if want, has := m.nvHostLogin(), slices.ContainsFunc(p.Network.Listen, app.HostSSH); want != has {
		if want {
			app.AddHostLogin(p)
		} else {
			for i := range p.Network.Listen {
				if app.HostSSH(p.Network.Listen[i]) {
					from := p.Network.Listen[i].From
					p.Network.Listen[i].From = slices.DeleteFunc(from, func(source string) bool { return source == "host" })
				}
			}
			p.Network.Listen = slices.DeleteFunc(p.Network.Listen, func(l policy.Listen) bool { return l.Port == 22 && len(l.From) == 0 })
		}
	}
	if len(f.gpu) > 0 || f.gpuCard != "" {
		p.GPU.Mode, p.GPU.Devices, p.GPU.Card = policy.GPUVFIO, f.gpu, f.gpuCard
		if m.nvDebianGPU() {
			p.Boot.Kernel = policy.KernelGPU
			if p.GPU.Driver == "" {
				p.GPU.Driver = "auto"
			}
		}
	} else {
		if p.GPU.Mode == policy.GPUVFIO && p.Boot.Kernel == policy.KernelGPU {
			p.Boot.Kernel = ""
		}
		p.GPU = policy.GPU{Mode: policy.GPUNone}
	}
	data, err := app.MarshalPolicy(p)
	if err != nil {
		return nil, nil, err
	}
	q, err := policy.Parse(data)
	if err != nil {
		return nil, nil, err
	}
	return q, data, nil
}

// nvBlocker says what stops Save ("" when nothing is known to).
func (m *dashModel) nvBlocker() string {
	f := m.nv
	host := m.nvHost()
	switch {
	case f.label == "":
		return "Give the VM a label first"
	case host == "":
		return "No free hostname is made from this label. Choose a hostname"
	case m.nvAutoStale():
		return "The hostname " + term.Clean(host) + " was taken since it was shown. Select Hostname to choose again"
	case m.nameTaken(host):
		return "A VM with the hostname " + term.Clean(host) + " exists. Choose another hostname"
	case m.keptStorage(host) == "disk":
		return "An imported disk of an earlier VM has the hostname " + term.Clean(host) + ". Choose another hostname"
	case m.keptStorage(host) == "vault" && !m.nvKeepsVault():
		return "A vault of an earlier VM has the hostname " + term.Clean(host) + ". Set Reuse Vault to Yes, or choose another hostname"
	case f.image == "":
		return "Choose the image"
	case f.policyProblem != "":
		return f.policyProblem
	}
	im, ok := m.nvImageInfo()
	if !ok {
		return "The image " + term.Clean(f.image) + " is no longer installed"
	}
	p, _, err := m.compose()
	if err != nil {
		return "The settings do not make a valid policy: " + term.Clean(err.Error())
	}
	if im.Error != "" {
		return "The image cannot start: " + strings.ToLower(term.Clean(shortReason(im.Error)))
	}
	if t := policy.Tier(im.Tier); t != "" && !t.AtLeast(p.Image.MinTier) {
		return fmt.Sprintf("The policy needs an image of tier %s or stronger. This image is %s", p.Image.MinTier, t)
	}
	switch {
	case f.awaitImagePolicy:
		return "Reading the saved policies"
	case im.NeedsVault && f.vaultMiB == 0:
		return "The image keeps its system in a vault. Choose a vault size"
	case im.NeedsScratch && f.scratch == 0:
		return "The image needs a scratch disk. Choose a scratch size"
	case im.NeedsLogin && m.nvHostLogin() && !m.nvKeepsVault() && !m.nvHasLoginKey():
		return "SSH key needed. The image takes a key from ~/.ssh for login, and there is none"
	}
	return ""
}

// nvValue is how a row's setting reads, and a short note.
func (m *dashModel) nvValue(row int) (value, note, style string) {
	f := m.nv
	im, hasImage := m.nvImageInfo()
	switch row {
	case nvLabel:
		if f.label == "" {
			return "Not Set", "", term.AnsiYellow
		}
		if f.labelAuto {
			return f.label, "Suggested. Enter changes it", term.AnsiBold
		}
		return f.label, "", term.AnsiBold
	case nvHostname:
		host := m.nvHost()
		switch {
		case f.hostManual:
			return host, "Manual. Fixed once the VM is saved", ""
		case host == "":
			return "Not Set", "Made from the label", term.AnsiYellow
		case m.nvAutoStale():
			note := "Taken since it was shown. Enter chooses again"
			if next := m.nvSuggest(); next != "" {
				note += ". Next free: " + next
			}
			return host, note, term.AnsiYellow
		}
		return host, "Automatic, from the label. Fixed once saved", ""
	case nvProject:
		if f.project == "" {
			return "No Project", "", term.AnsiDim
		}
		return f.projectName, "Joins the project when it is saved", ""
	case nvImage:
		if f.image == "" {
			return "Not Chosen", "", term.AnsiYellow
		}
		note := app.Dash(im.Tier)
		if im.Release != 0 {
			note += fmt.Sprintf(", release %d", im.Release)
		}
		if t := f.tmpl; t != nil && t.Pol.Image.Name != "" && t.Pol.Image.Name != f.image {
			note += ". Replaces the template's " + term.Clean(t.Pol.Image.Name)
		}
		return f.image, note, ""
	case nvTemplate:
		if f.policyProblem != "" {
			return "Choose a Template", f.policyProblem, term.AnsiYellow
		}
		if f.tmpl == nil {
			return "Blank Policy", "", ""
		}
		return f.tmpl.Label(), "Policy file: " + term.Clean(f.tmpl.Path), ""
	case nvCPU:
		return fmt.Sprintf("%d", f.vcpus), "", ""
	case nvMemory:
		return term.SizeMiB(f.memMiB), "", ""
	case nvVault:
		note, kind := "Disk that stays between runs", ""
		switch {
		case f.tmpl != nil && f.tmpl.Pol.Resources.VaultSeal == policy.VaultSealOff:
			note, kind = "Encryption turned off by the policy", term.AnsiYellow
		case hasImage && im.NeedsVault:
			note = "The image keeps its system here"
		}
		if f.vaultMiB == 0 {
			if hasImage && im.NeedsVault {
				return "None", "The image needs one", term.AnsiYellow
			}
			return "None", note, term.AnsiDim
		}
		return term.SizeMiB(f.vaultMiB), note, kind
	case nvReuseVault:
		if f.vaultMiB == 0 {
			return "N/A", "Add a vault to use this setting", term.AnsiDim
		}
		if f.reuseVault {
			if m.stor != nil {
				for _, v := range m.stor.Vaults {
					if v.Name == m.nvHost() && v.Error == "" {
						return "Yes", fmt.Sprintf("Attach vault %s, %s, owner uid %d", term.Clean(v.Name), term.SizeMiB(v.MiB), v.OwnerUID), term.AnsiYellow
					}
				}
			}
			return "Yes", "Attach the existing vault for this hostname", term.AnsiYellow
		}
		return "No", "Refuse to attach a vault kept by an earlier VM", term.AnsiDim
	case nvScratch:
		note, kind := "Temporary disk, emptied every run", ""
		if f.tmpl != nil && f.tmpl.Pol.Resources.ScratchEncryption == policy.ScratchEncryptOff {
			note, kind = "Encryption turned off by the policy", term.AnsiYellow
		}
		if f.scratch == 0 {
			if hasImage && im.NeedsScratch {
				return "None", "The image needs one", term.AnsiYellow
			}
			return "None", "Temporary disk, emptied every run", term.AnsiDim
		}
		return term.SizeMiB(f.scratch), note, kind
	case nvInternet:
		// The row says what the policy reaches: with the image's sources
		// added, None reads Image Sources Only.
		v, note := "From the Template", ""
		if i := slices.IndexFunc(app.NetworkChoices, func(c app.NetworkChoice) bool { return c.ID == f.internet }); i >= 0 {
			v = app.NetworkChoices[i].Label
			if app.NetworkChoices[i].Hosts {
				note = strings.Join(f.allow, ", ")
			}
			if f.internet == "web-full" {
				return v, "This VM can send data to any site", term.AnsiYellow
			}
		}
		if added := m.nvAddedSources(); len(added) > 0 {
			if f.internet == "none" {
				return "Package Sources Only", strings.Join(added, ", ") + ", read-only HTTPS", ""
			}
			if note != "" {
				note += "; "
			}
			note += "Plus " + strings.Join(added, ", ") + " for the image"
		}
		return v, note, ""
	case nvSources:
		missing := m.nvMissingSources()
		switch {
		case len(missing) == 0:
			return "Reached", strings.Join(im.NeedsSources, ", ") + " through the Internet setting", term.AnsiDim
		case m.nvAddSources():
			return "Allowed", strings.Join(missing, ", ") + " on port 443, read-only, for the image", ""
		}
		return "Not Allowed", "The image installs from " + strings.Join(missing, ", ") + ". Enter allows it on port 443, read-only", term.AnsiYellow
	case nvLogin:
		if m.nvHostLogin() {
			if m.nvVaultLogin() {
				return "On", nvVaultKeys, term.AnsiYellow
			}
			return "On", "Port 22 is open to this host", ""
		}
		if hasImage && im.NeedsLogin {
			return "Off", "The image makes a login for SSH. Enter opens port 22 to this host", term.AnsiYellow
		}
		return "Off", "", term.AnsiDim
	case nvGPU:
		if len(f.gpu) == 0 && f.gpuCard == "" {
			return "None", "", term.AnsiDim
		}
		if m.nvDebianGPU() {
			driver := "auto"
			if f.tmpl != nil && f.tmpl.Pol.GPU.Driver != "" {
				driver = f.tmpl.Pol.GPU.Driver
			}
			return f.gpuLabel, "Managed GPU kernel. Driver " + driver, term.AnsiYellow
		}
		return f.gpuLabel, "Handed to the VM while it runs", term.AnsiYellow
	case nvExport:
		if f.save {
			return "Yes", "Also writes " + term.Clean(m.nvHost()) + ".json, a separate file for later VMs", ""
		}
		return "No", "The VM keeps its own settings either way", term.AnsiDim
	case nvSettings:
		if why := m.nvBlocker(); why != "" {
			return "Not Ready", why, term.AnsiYellow
		}
		if warn := m.nvNeedsWarning(); warn != "" {
			return "Warning", warn, term.AnsiYellow
		}
		return "Valid", "", term.AnsiGreen
	case nvCapacity:
		switch {
		case f.checked == "" || f.checked != m.nvCheckKey():
			return "Unchecked", "Enter checks the host now", term.AnsiDim
		case f.checkedShort:
			return "Insufficient", "The host is short of room. Enter checks again", term.AnsiYellow
		}
		return "Available", "The host has room now. A start checks again", term.AnsiGreen
	case nvSave, nvStart:
		value, note := "Stopped", "Saves the VM. It starts later from Machines"
		if row == nvStart {
			value, note = "Running", "Saves the VM and starts it now"
		}
		if m.nvBlocker() != "" {
			return value, note, term.AnsiDim
		}
		return value, note, ""
	}
	return "", "", ""
}

// newVMScreen draws the form and, under it, the policy it composes.
func (m *dashModel) newVMScreen(w, room int) []string {
	if m.nv.review {
		if plan := m.nv.capacity; plan != nil {
			lines := []string{m.titleLine("START CAPACITY", plan.Name, w), ""}
			for _, row := range app.StartPlanRows(plan) {
				lines = append(lines, wrapText("  "+row[0]+"  "+term.Clean(row[1]), w)...)
			}
			for _, problem := range plan.Capacity.Problems {
				lines = append(lines, "", "  Capacity shortfall")
				lines = append(lines, wrapText("  "+term.Clean(problem), w)...)
			}
			return m.pageWindow(lines, room, w, &m.nv.reviewTop)
		}
		if m.nv.compare {
			return m.pageWindow(m.nvCompareLines(w), room, w, &m.nv.reviewTop)
		}
		lines := []string{m.titleLine("THE POLICY", m.nvHost(), w), ""}
		if p, _, err := m.compose(); err != nil {
			lines = append(lines, m.fit(plain(" "+term.Clean(err.Error())), w, false, ""))
		} else {
			m.policyRows(p, w, &lines)
		}
		return m.pageWindow(lines, room, w, &m.nv.reviewTop)
	}
	var all []string
	lines := []int{-1, -1}
	add := func(line string, item int) { all, lines = append(all, line), append(lines, item) }
	all = append(all, m.titleLine("NEW VM", "The policy is made from these settings", w), "")
	items := m.nvVisible()
	if !slices.Contains(items, m.nv.sel) {
		if g := nvGroupOf(m.nv.sel); g >= 0 {
			m.nv.sel = g // a setting that is no longer shown: its group
		} else {
			m.nv.sel = nvActions
		}
		items = m.nvVisible()
	}
	type line struct {
		item                      int
		label, value, note, style string
		indent                    string
	}
	var rows []line
	lw, vw := 0, 0
	for _, it := range items {
		if it == nvActions {
			continue
		}
		l := line{item: it, indent: "  "}
		switch {
		case nvIsGroup(it):
			l.label = nvGroupLabels[it]
			l.indent = "▸ "
			if m.nvOpen(it) {
				l.indent = "▾ "
			}
			l.value, l.note, l.style = m.nvGroupValue(it)
		default:
			l.label = nvLabels[it]
			if nvGroupOf(it) >= 0 {
				l.indent = "    "
			}
			l.value, l.note, l.style = m.nvValue(it)
		}
		lw = max(lw, textCells(l.indent)+len(l.label))
		if !nvIsGroup(it) {
			vw = max(vw, textCells(term.Clean(l.value)))
		}
		rows = append(rows, l)
	}
	// A group's value is its summary: it takes the room it needs, and its
	// note follows when there is room.
	vw = min(vw, max(w-lw-6, 10), 28)
	for _, l := range rows {
		v := term.Clean(l.value)
		cut := clipRunes([]rune(v), vw, true)
		if nvIsGroup(l.item) {
			cut = []rune(v) // the summary is never cut short here: fit ends the line
		}
		pad := strings.Repeat(" ", max(lw-textCells(l.indent)-len(l.label), 0)+2)
		labelStyle := term.AnsiDim
		if nvIsGroup(l.item) {
			labelStyle = term.AnsiBold
		}
		var segs []seg
		if l.item == m.nv.sel && strings.HasPrefix(l.indent, " ") {
			segs = append(segs, seg{m.selMarker(), term.AnsiBold + term.AnsiBrightBlue}, seg{l.indent[1:] + l.label + pad, labelStyle})
		} else {
			segs = append(segs, seg{l.indent + l.label + pad, labelStyle})
		}
		segs = append(segs,
			seg{string(cut) + strings.Repeat(" ", max(vw-runesCells(cut), 0)) + "  ", l.style},
			seg{term.Clean(l.note), term.AnsiDim})
		whole := ""
		if l.item == m.nv.sel {
			whole = stRev
		}
		add(m.fit(segs, w, true, whole), l.item)
	}
	add("", -1)
	if why := m.nvBlocker(); why != "" {
		for _, t := range wrapText("Not Ready: "+term.Clean(why), w-2) {
			add(m.fit([]seg{{"  " + t, term.AnsiYellow}}, w, false, ""), -1)
		}
	} else {
		for _, n := range m.nvNotes() {
			for _, t := range wrapText(n, w-2) {
				add(m.fit(plain("  "+t), w, false, ""), -1)
			}
		}
	}
	if m.nvVaultLogin() {
		// Here and not only in Access, which is closed at first.
		for _, t := range wrapText(nvVaultKeys+". A failed SSH login does not mean that the vault is damaged.", w-2) {
			add(m.fit([]seg{{"  " + t, term.AnsiYellow}}, w, false, ""), -1)
		}
	}
	add("", -1)
	add(m.nvActsLine(w), nvActions)
	if why := m.nvConnectWhy(); why != "" && m.nvBlocker() == "" {
		for _, t := range wrapText("Create and Connect is not available. "+why, w-2) {
			add(m.fit([]seg{{"  " + t, term.AnsiDim}}, w, false, ""), -1)
		}
	}
	if p, _, err := m.compose(); err == nil && room-len(all) > 4 {
		// The complete policy under the form, when the window has room.
		add("", -1)
		add(m.fit([]seg{{" THE POLICY", term.AnsiBold + term.AnsiBrightBlue}}, w, false, ""), -1)
		before := len(all)
		m.policyRows(p, w, &all)
		for range all[before:] {
			lines = append(lines, -1)
		}
	}
	m.nv.lines = lines
	if len(all) <= room {
		m.nv.top = 0
		return all
	}
	// Keep the selected line in view; the policy under it scrolls.
	top := min(m.nv.top, len(all)-room)
	row := slices.Index(lines, m.nv.sel)
	if row < top {
		top = row
	} else if row >= top+room {
		top = row - room + 1
	}
	m.nv.top = max(top, 0)
	return all[m.nv.top : m.nv.top+room]
}

// newVMKey handles keys on the form.
func (m *dashModel) newVMKey(k dashKey) *app.DashAction {
	if m.nv.review {
		switch k.code {
		case keyEsc, keyEnter:
			m.nv.review, m.nv.compare = false, false
			m.nv.capacity = nil
		case keyUp:
			m.nv.reviewTop--
		case keyDown:
			m.nv.reviewTop++
		case keyPgUp:
			m.nv.reviewTop -= 10
		case keyPgDn:
			m.nv.reviewTop += 10
		case keyHome:
			m.nv.reviewTop = 0
		case keyEnd:
			m.nv.reviewTop = math.MaxInt
		case keyRune:
			switch k.r {
			case 'q':
				m.nv.review, m.nv.compare = false, false
				m.nv.capacity = nil
			case 'k':
				m.nv.reviewTop--
			case 'j':
				m.nv.reviewTop++
			}
		}
		return nil
	}
	switch k.code {
	case keyTab, keyBackTab:
		return nil // a half-filled form is only left with Esc, never by a slip
	case keyEsc:
		m.mode = m.runBack
		m.say("Cancelled", false)
	case keyUp, keyDown, keyHome, keyEnd, keyPgUp, keyPgDn:
		rows := m.nvVisible()
		i := max(slices.Index(rows, m.nv.sel), 0)
		moveSel(&i, len(rows), k.code)
		m.nv.sel = rows[i]
	case keyLeft, keyRight:
		switch {
		case m.nv.sel == nvActions:
			step := -1
			if k.code == keyRight {
				step = 1
			}
			m.nvPickAct(m.nvActIndex() + step)
		case nvIsGroup(m.nv.sel):
			m.nvToggle(m.nv.sel, k.code == keyRight)
		case k.code == keyLeft && nvGroupOf(m.nv.sel) >= 0:
			m.nvToggle(nvGroupOf(m.nv.sel), false)
		}
	case keyEnter:
		return m.nvChange()
	case keyRune:
		switch k.r {
		case 'j':
			return m.newVMKey(dashKey{code: keyDown})
		case 'k':
			return m.newVMKey(dashKey{code: keyUp})
		case 'c':
			return m.nvActKey(nvActConnect)
		case 'y':
			return m.nvActKey(nvActStart)
		case 's':
			return m.nvActKey(nvActSave)
		case 'v':
			m.nv.review, m.nv.compare, m.nv.reviewTop = true, false, 0
		case 'p':
			return m.nvStartPlan()
		case '?', 'h':
			m.openHelp(modeLaunch)
		}
	}
	return nil
}

// nvMenu asks one of the choices for a row; done gets the index.
func (m *dashModel) nvMenu(title string, labels []string, notes []string, cur int, done func(int)) {
	var items []menuItem
	for i, l := range labels {
		n := ""
		if i < len(notes) {
			n = notes[i]
		}
		items = append(items, menuItem{label: l, note: n})
	}
	m.askMenu(title, items, max(cur, 0), modeLaunch, func(i int) *app.DashAction {
		done(i)
		return nil
	})
}

func sizeLabels(sizes []int, zero string) []string {
	var out []string
	for _, s := range sizes {
		if s == 0 {
			out = append(out, zero)
		} else {
			out = append(out, term.SizeMiB(s))
		}
	}
	return out
}

// nvChange is Enter on a row: it changes the setting, opens or closes a
// group, or runs the selected action.
func (m *dashModel) nvChange() *app.DashAction {
	f := &m.nv
	if nvIsGroup(f.sel) {
		m.nvToggle(f.sel, !m.nvOpen(f.sel))
		return nil
	}
	if f.sel == nvActions {
		return m.nvActKey(m.nvActs()[m.nvActIndex()])
	}
	switch f.sel {
	case nvLabel:
		m.askNVLabel(f.label)
	case nvHostname:
		if m.nvAutoStale() {
			m.askNVHostname("") // an empty answer takes the next free one
			break
		}
		m.askNVHostname(m.nvHost())
	case nvProject:
		projects, _ := cachedProjectIndex()
		labels, notes := []string{"No Project"}, []string{"Keep the VM separate"}
		cur := 0
		for i, p := range projects {
			labels = append(labels, term.Clean(p.Name))
			notes = append(notes, fmt.Sprintf("%d %s", len(p.Members), term.Plural(len(p.Members), "member", "members")))
			if p.Path == f.project {
				cur = i + 1
			}
		}
		if len(projects) == 0 {
			m.say("No projects. Create one on Home › Projects", false)
			return nil
		}
		m.nvMenu("Project", labels, notes, cur, func(i int) {
			f.project, f.projectName = "", ""
			if i > 0 {
				f.project, f.projectName = projects[i-1].Path, projects[i-1].Name
			}
		})
	case nvImage:
		if m.stor == nil || len(m.stor.Images) == 0 {
			switch {
			case m.stErr != "":
				m.say(m.stErr+". Reading images again", true)
			case m.stor == nil:
				m.say("Reading installed images", false)
			default:
				m.say("No images installed. Install the prebuilt release or build an image first", true)
			}
			return &app.DashAction{Req: helperipc.Request{Op: opStorage}, Local: true}
		}
		var labels, notes []string
		cur := 0
		for i, im := range m.stor.Images {
			labels = append(labels, im.Name)
			note := "Ready"
			switch {
			case im.Error != "":
				note = shortReason(im.Error)
			case im.NeedsVault:
				note = "System Kept in a Vault"
			}
			notes = append(notes, note)
			if im.Name == f.image {
				cur = i
			}
		}
		m.nvMenu("Image the new VM starts from", labels, notes, cur, func(i int) {
			im, ok := m.nvFindImage(labels[i])
			if !ok {
				m.say("That image is no longer installed. Choose an image again", true)
				return
			}
			if im.Error != "" {
				m.say("The image cannot start: "+strings.ToLower(term.Clean(shortReason(im.Error))), true)
				return
			}
			m.nvChooseImage(im)
			f.imageFromTemplate = false
		})
	case nvTemplate:
		labels, notes := []string{"Blank Policy"}, []string{"Only what this screen sets"}
		var choices []app.PolFile
		cur := 0
		for _, pf := range m.polFiles {
			if pf.Pol == nil {
				continue
			}
			labels = append(labels, pf.Label())
			notes = append(notes, pf.Dir+" · "+policyInternet(pf.Pol)+", "+term.SizeMiB(pf.Pol.Resources.MemoryMiB))
			choices = append(choices, pf)
			if f.tmpl != nil && pf.Path == f.tmpl.Path {
				cur = len(choices)
			}
		}
		m.nvMenu("Start From", labels, notes, cur, func(i int) {
			if i == 0 {
				m.setNVTemplate(nil)
				return
			}
			m.setNVTemplate(&choices[i-1])
			m.nvTemplateImage()
		})
	case nvCPU:
		var labels []string
		cur := 0
		for i, n := range nvCPUs {
			labels = append(labels, fmt.Sprintf("%d", n))
			if n == f.vcpus {
				cur = i
			}
		}
		m.nvMenu("CPU cores", labels, nil, cur, func(i int) { f.vcpus, f.cpuSet = nvCPUs[i], true })
	case nvMemory:
		m.nvMenu("Memory", sizeLabels(nvMemories, ""), nil, slices.Index(nvMemories, f.memMiB), func(i int) { f.memMiB, f.memSet = nvMemories[i], true })
	case nvVault:
		sizes := append([]int{0}, vaultSizes...)
		notes := []string{"No disk that stays"}
		if im, ok := m.nvImageInfo(); ok && im.NeedsVault {
			sizes, notes = vaultSizes, nil // the image cannot run without one
		}
		m.nvMenu("Vault size. It can grow later.", sizeLabels(sizes, "None"), notes, slices.Index(sizes, f.vaultMiB), func(i int) {
			f.vaultMiB = sizes[i]
			if f.vaultMiB == 0 {
				f.reuseVault = false
			}
		})
	case nvReuseVault:
		if f.vaultMiB != 0 {
			f.reuseVault = !f.reuseVault
		}
	case nvScratch:
		sizes := nvScratchSizes
		if im, ok := m.nvImageInfo(); ok && im.NeedsScratch {
			sizes = nvScratchSizes[1:]
		}
		m.nvMenu("Scratch size", sizeLabels(sizes, "None"), nil, slices.Index(sizes, f.scratch), func(i int) { f.scratch = sizes[i] })
	case nvInternet:
		var keys, labels, notes []string
		hosts := map[string]bool{}
		for _, c := range app.NetworkChoices {
			keys, labels, notes = append(keys, c.ID), append(labels, c.Label), append(notes, c.Note)
			hosts[c.ID] = c.Hosts
		}
		if f.tmpl != nil {
			keys, labels, notes = append(keys, "template"), append(labels, "From the Template"), append(notes, "The template's own rules")
		}
		cur := slices.Index(keys, f.internet)
		if im, ok := m.nvImageInfo(); ok && len(im.NeedsSources) > 0 {
			// The image's sources alone, read-only: None plus the
			// Image Sources row, in one choice.
			keys = slices.Insert(keys, 1, nvSourcesOnly)
			labels = slices.Insert(labels, 1, "Package Sources Only")
			notes = slices.Insert(notes, 1, strings.Join(im.NeedsSources, ", ")+", Read-Only HTTPS")
			switch {
			case f.internet == "none" && len(m.nvAddedSources()) > 0:
				cur = 1
			case cur >= 1:
				cur++
			}
		}
		m.nvMenu("Internet access", labels, notes, cur, func(i int) {
			key := keys[i]
			if key == nvSourcesOnly {
				f.internet, f.allow = "none", nil
				f.internetSet, f.sources, f.sourcesSet = true, true, true
				return
			}
			if !hosts[key] {
				f.internet, f.allow = key, nil
				f.internetSet, f.sourcesSet = true, false
				return
			}
			m.askText(app.HostsPrompt, modeLaunch, func(s string) *app.DashAction {
				if hosts := strings.Fields(s); len(hosts) > 0 {
					f.internet, f.allow = key, hosts
					f.internetSet, f.sourcesSet = true, false
				}
				return nil
			})
			m.text.buf = []rune(strings.Join(f.allow, " "))
		})
	case nvSources:
		if len(m.nvMissingSources()) == 0 {
			m.say("The Internet setting already reaches the image's sources", false)
			break
		}
		f.sources, f.sourcesSet = !m.nvAddSources(), true
	case nvLogin:
		f.login, f.loginSet = !m.nvHostLogin(), true
	case nvGPU:
		labels, notes := []string{"None"}, []string{""}
		var cards []helperipc.GPUCard
		if m.stor != nil {
			for _, c := range m.stor.Cards {
				if c.State == helperipc.CardUnsupported {
					continue
				}
				labels = append(labels, c.Addr)
				notes = append(notes, app.Shown(c.State))
				cards = append(cards, c)
			}
			if len(cards) == 0 {
				notes[0] = "This host has no supported GPU"
			}
		}
		m.nvMenu("GPU", labels, notes, 0, func(i int) {
			if i == 0 {
				f.gpu, f.gpuCard, f.gpuLabel = nil, "", ""
				return
			}
			c := cards[i-1]
			f.gpu, f.gpuCard, f.gpuLabel = append([]string{c.Addr}, c.Others...), "", c.Addr
		})
	case nvExport:
		f.save = !f.save
	case nvSettings:
		if why := m.nvBlocker(); why != "" {
			m.say(why, true)
		}
	case nvCapacity:
		return m.nvStartPlan()
	case nvSave:
		return m.nvSave(false, false)
	case nvStart:
		return m.nvSave(true, false)
	}
	return nil
}

// nvChooseImage makes im the new VM's image, with the policy named like it
// as the template when the form has none of its own.
func (m *dashModel) nvChooseImage(im helperipc.ImageInfo) {
	f := &m.nv
	keep := m.nvKeepChoices()
	if f.image != im.Name {
		f.image, f.sourcesSet = im.Name, false // a choice was for the other image's hosts
		keep = m.nvKeepChoices()
		if f.autoPolicy || f.policyProblem != "" {
			m.setNVTemplate(nil)
		}
	}
	m.nvImageDefaults()
	keep()
	f.awaitImagePolicy = im.Boot != "disk" && f.tmpl == nil && !m.polLoaded
	m.nvImageStorage(im)
	m.nvAutoLabel(im.Name)
}

// nvKeepChoices notes what was chosen on the form itself, and returns
// what puts it back after the template changes by itself (another image,
// or the policy files read again). A choice is never undone silently.
func (m *dashModel) nvKeepChoices() func() {
	f := &m.nv
	saved := *f
	saved.allow = slices.Clone(f.allow)
	return func() {
		if saved.cpuSet {
			f.vcpus, f.cpuSet = saved.vcpus, true
		}
		if saved.memSet {
			f.memMiB, f.memSet = saved.memMiB, true
		}
		if saved.internetSet {
			f.internet, f.allow, f.internetSet = saved.internet, saved.allow, true
		}
		if saved.sourcesSet {
			f.sources, f.sourcesSet = saved.sources, true
		}
		if saved.loginSet {
			f.login, f.loginSet = saved.login, true
		}
	}
}

// nvRefreshAuto chooses the image's policy again from the files just read,
// so the form never keeps a copy that the file no longer says.
func (m *dashModel) nvRefreshAuto() {
	f := &m.nv
	if !f.autoPolicy {
		return
	}
	keep := m.nvKeepChoices()
	m.setNVTemplate(nil)
	m.nvImageDefaults()
	keep()
}

// nvInstalled is the installed policy that personal template t is used in
// place of, if the list has it.
func (m *dashModel) nvInstalled(t *app.PolFile) (*app.PolFile, bool) {
	for i := range m.polFiles {
		pf := &m.polFiles[i]
		if pf.File == t.File && strings.HasPrefix(pf.Path, app.SystemPolicyDir+"/") && pf.Pol != nil {
			return pf, true
		}
	}
	return nil, false
}

// nvOverride is how the VM made with a personal copy of the image's policy
// differs from the VM made with the installed policy it is used in place of.
type nvOverride struct {
	installed *app.PolFile
	changes   []string // what the VM gets with the personal copy
	unused    []string // differences in the files that the form's settings replace
	compare   []string // both VMs' policies line by line, when changes leave a difference out
	key       string   // the review an approval holds for
}

// nvOverrideReview compares the policy the form makes with the policy it
// would make after Use Installed Policy, which keeps the choices made on
// the form. Nil when the form does not use a personal copy chosen by itself
// for the image, or the VM is the same either way.
func (m *dashModel) nvOverrideReview() *nvOverride {
	f := &m.nv
	if !f.autoPolicy || f.tmpl == nil || f.tmpl.Pol == nil || !m.nvOverrides(f.tmpl) {
		return nil
	}
	installed, ok := m.nvInstalled(f.tmpl)
	if !ok {
		return nil
	}
	o := &nvOverride{installed: installed}
	mine, mineText, err := m.compose()
	theirs, theirsText, err2 := m.nvComposeWithInstalled(installed)
	if err != nil || err2 != nil {
		// No VM to compare: compare the files, in full.
		mine, theirs, mineText, theirsText = f.tmpl.Pol, installed.Pol, f.tmpl.Text, installed.Text
		o.changes, _ = app.PolicyChanges(theirs, mine)
		o.compare = app.PolicyTextDiff(theirsText, mineText, 2)
	} else {
		var complete bool
		o.changes, complete = app.PolicyChanges(theirs, mine)
		if !complete {
			o.compare = app.PolicyTextDiff(theirsText, mineText, 2)
		}
		files, _ := app.PolicyChanges(installed.Pol, f.tmpl.Pol)
		for _, l := range files {
			if !slices.Contains(o.changes, l) {
				o.unused = append(o.unused, l)
			}
		}
	}
	if len(o.changes) == 0 && len(o.compare) == 0 {
		return nil
	}
	parts := []string{f.tmpl.Path, string(f.tmpl.Text), installed.Path, string(installed.Text)}
	for _, l := range [][]string{o.changes, o.unused, o.compare} {
		parts = append(parts, strings.Join(l, "\n"))
	}
	o.key = strings.Join(parts, "\x00")
	return o
}

// nvCompareLines is the review of a personal copy: the policy the VM gets
// with the installed policy and with the personal copy, line by line.
func (m *dashModel) nvCompareLines(w int) []string {
	lines := []string{m.titleLine("COMPARED WITH THE INSTALLED POLICY", m.nvHost(), w), ""}
	say := func(text, style string) {
		for _, l := range wrapText(text, w-2) {
			lines = append(lines, m.fit([]seg{{"  " + l, style}}, w, false, ""))
		}
	}
	f := &m.nv
	var installed *app.PolFile
	ok := f.tmpl != nil
	if ok {
		installed, ok = m.nvInstalled(f.tmpl)
	}
	if !ok {
		say("The form does not use a personal copy of an installed policy.", term.AnsiDim)
		return lines
	}
	_, mine, err := m.compose()
	_, theirs, err2 := m.nvComposeWithInstalled(installed)
	if err != nil || err2 != nil {
		mine, theirs = f.tmpl.Text, installed.Text
		say("The settings do not make a valid policy, so the two files are compared.", term.AnsiYellow)
	}
	say("Lines marked - are in the policy made with "+term.Clean(installed.Path)+". Lines marked + are in the policy made with "+term.Clean(f.tmpl.Path)+".", term.AnsiDim)
	lines = append(lines, "")
	diff, block := app.PolicyTextCompare(theirs, mine, 3)
	if diff == nil {
		say("The two policies are the same.", "")
	}
	if block {
		say("The change is large, so the changed lines are shown as one block: all removed lines, then all added lines.", term.AnsiYellow)
		lines = append(lines, "")
	}
	for _, l := range diff {
		style := ""
		switch l[0] {
		case '-':
			style = term.AnsiRed
		case '+':
			style = term.AnsiGreen
		}
		lines = append(lines, m.fit([]seg{{" " + term.Clean(l), style}}, w, false, ""))
	}
	return lines
}

// nvComposeWithInstalled is the policy the form would make after Use
// Installed Policy. The form itself does not change.
func (m *dashModel) nvComposeWithInstalled(installed *app.PolFile) (*policy.Policy, []byte, error) {
	saved := m.nv
	defer func() { m.nv = saved }()
	keep := m.nvKeepChoices()
	m.setNVTemplate(installed)
	keep()
	return m.compose()
}

// nvAskOverride shows how a personal copy changes the VM and asks which
// policy the new VM uses before anything is saved. Cancel is first and
// chosen, and every line must be shown before another choice counts.
func (m *dashModel) nvAskOverride(start, connect bool, o *nvOverride) {
	f := &m.nv
	t := f.tmpl
	info := []string{"Your personal policy differs from the installed policy. The form uses " + term.Clean(t.Path) + " in place of " + term.Clean(o.installed.Path) + "."}
	if len(o.changes) > 0 {
		info = append(info, "For this VM:")
		for _, c := range o.changes {
			info = append(info, "  "+term.Clean(c))
		}
	}
	if len(o.unused) > 0 {
		info = append(info, "Not used for this VM, because the form's settings replace them:")
		for _, c := range o.unused {
			info = append(info, "  "+term.Clean(c))
		}
	}
	if len(o.compare) > 0 {
		info = append(info, "Other settings differ too. The two policies, line by line (- installed, + personal):")
		for _, c := range o.compare {
			info = append(info, "  "+term.Clean(c))
		}
	}
	if t.Pol != nil && t.Pol.Network.HostExec {
		if im, ok := m.nvImageInfo(); ok && im.NeedsVault {
			info = append(info, "On the "+term.Clean(f.image)+" image, host commands and agent file copies run as root in the VM. SSH logs in as the login user.")
		}
	}
	items := []menuItem{
		{label: "Cancel", note: "Back to the form. Nothing is saved"},
		{label: "Review Changes", note: "Compare the two policies line by line"},
		{label: "Use Installed Policy", note: "Use " + term.Clean(o.installed.Path) + " for this VM"},
		{label: "Use Personal Policy", note: "Allow the changes listed above"},
	}
	m.askMenuInfo("Personal Policy", info, items, 0, modeLaunch, func(i int) *app.DashAction {
		switch i {
		case 1:
			f.review, f.compare, f.reviewTop = true, true, 0
		case 2:
			installed, ok := m.nvInstalled(t)
			if !ok {
				m.say("The installed policy is no longer listed. Choose a template", true)
				return nil
			}
			keep := m.nvKeepChoices()
			m.setNVTemplate(installed)
			keep()
			m.say("Using the installed policy. Choose an action again", false)
		case 3:
			f.approved = o.key
			return m.nvSave(start, connect)
		}
		return nil
	})
}

// nvAutoCurrent checks that the policy file chosen by itself for the image
// still reads as the form shows it. A changed file is read again; a file
// that cannot be read stops the save.
func (m *dashModel) nvAutoCurrent() (*app.DashAction, bool) {
	f := &m.nv
	if !f.autoPolicy || f.tmpl == nil {
		return nil, true
	}
	data, err := os.ReadFile(f.tmpl.Path)
	switch {
	case err != nil:
		m.say("Cannot read the policy file "+term.Clean(f.tmpl.Path)+". Choose a template", true)
		return nil, false
	case !bytes.Equal(data, f.tmpl.Text):
		m.say("The policy file "+term.Clean(f.tmpl.Path)+" changed. The form reads it again. Check the form, then choose an action again", true)
		return &app.DashAction{Req: helperipc.Request{Op: opPolicyScan}, Local: true}, false
	}
	return nil, true
}

// nvCheckKey is what a capacity check is for: the image, the policy and
// the vault choice. Any change makes an earlier check out of date.
func (m *dashModel) nvCheckKey() string {
	_, data, err := m.compose()
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%s\x00%t\x00%s", m.nv.image, m.nv.reuseVault, data)
}

// nvShortage is the shortfall that the current capacity check measured
// for this exact configuration, or "". A check made for another
// configuration neither blocks nor allows a start.
func (m *dashModel) nvShortage() string {
	f := &m.nv
	if !f.checkedShort || f.checked == "" || f.checked != m.nvCheckKey() {
		return ""
	}
	if len(f.shortBy) == 0 {
		return "The host is short of room"
	}
	return term.Clean(strings.Join(f.shortBy, ". "))
}

func (m *dashModel) nvStartPlan() *app.DashAction {
	if why := m.nvBlocker(); why != "" {
		m.say(why, true)
		return nil
	}
	_, data, err := m.compose()
	if err != nil {
		m.say(term.Clean(err.Error()), true)
		return nil
	}
	m.say("Checking start capacity", false)
	return &app.DashAction{Req: helperipc.Request{Op: helperipc.OpStartPlan, Image: m.nv.image, Policy: string(data), ReuseVault: m.nv.reuseVault}}
}

func (m *dashModel) nvStartPlanResult(r dashResult) {
	// A late reply belongs only to the configuration that requested it.
	if m.mode != modeLaunch || m.nv.review || m.nv.image != r.act.Req.Image || m.nv.reuseVault != r.act.Req.ReuseVault {
		return
	}
	_, current, err := m.compose()
	if err != nil || string(current) != r.act.Req.Policy {
		return
	}
	switch {
	case r.err != nil:
		m.say("Cannot check start capacity: "+term.Clean(r.err.Error()), true)
	case r.resp == nil:
		m.say("The daemon did not return a start plan", true)
	case r.resp.Error != "":
		m.say(term.Clean(r.resp.Error), true)
	case r.resp.StartPlan != nil:
		short := len(r.resp.StartPlan.Capacity.Problems) != 0
		m.nv.capacity, m.nv.review, m.nv.compare, m.nv.reviewTop = r.resp.StartPlan, true, false, 0
		m.nv.checked, m.nv.checkedShort = m.nvCheckKey(), short
		m.nv.shortBy = slices.Clone(r.resp.StartPlan.Capacity.Problems)
		m.say("Capacity check complete", short)
	default:
		m.say("The daemon did not return a start plan", true)
	}
}

// nvSave saves the VM the form describes, and with start also starts it,
// exporting the policy file once it is saved when asked. With connect, an
// SSH session to the boot that started follows. It is always a new VM: the
// daemon refuses a hostname that was taken since, and never replaces a
// saved VM.
func (m *dashModel) nvSave(start, connect bool) *app.DashAction {
	m.nv.keysAt = time.Time{} // check the keys again at launch
	if why := m.nvBlocker(); why != "" {
		m.say(why, true)
		return nil
	}
	if a, ok := m.nvAutoCurrent(); !ok {
		return a
	}
	if o := m.nvOverrideReview(); o != nil && m.nv.approved != o.key {
		m.nvAskOverride(start, connect, o)
		return nil
	}
	if why := m.nvShortage(); start && why != "" {
		m.say(why+". Press p to check again, or s to save it stopped", true)
		return nil
	}
	if !start && m.nvKeepsVault() {
		m.say("A kept vault is attached by Create and Start only", true)
		return nil
	}
	_, data, err := m.compose()
	if err != nil {
		m.say(term.Clean(err.Error()), true)
		return nil
	}
	keys := loginKeys()
	im, _ := m.nvImageInfo()
	hostLogin := im.NeedsLogin && m.nvHostLogin()
	m.nv.keysAt, m.nv.hasKeys = m.clockNow(), len(keys) > 0
	noKey := hostLogin && len(keys) == 0
	if noKey && !m.nvKeepsVault() {
		m.say("SSH key needed. The image takes a key from ~/.ssh for login, and there is none. Make a key, then try again", true)
		return nil
	}
	host, label := m.nvHost(), m.nv.label
	shown := app.LabelAndHost(label, host)
	inProject := ""
	if m.nv.project != "" {
		inProject = " in " + term.Clean(m.nv.projectName)
	}
	// Saved first, then in the project, then started: see runNewVM.
	a := app.DashAction{Req: helperipc.Request{Op: opNewVM, Policy: string(data), Image: m.nv.image, Label: label, LoginKeys: keys},
		Local: true, Project: m.nv.project, Busy: "saving " + shown, Done: "Saved " + shown + ", stopped" + inProject}
	if start {
		a.Req.Op, a.Busy, a.Done = opNewVMStart, "starting "+shown, "Started "+shown+inProject
		a.Req.ReuseVault = m.nvKeepsVault()
		a.Connect = connect
		switch {
		case noKey:
			a.Done += ". " + nvVaultKeys
		case hostLogin && !connect:
			a.Done += ". Its console shows the first start. Log in over SSH when it is ready"
		}
	}
	if m.nv.save {
		// Written once the VM is saved. A file that cannot be written is
		// reported on its own.
		a.Argv = []string{host + ".json", string(data), ""}
	}
	m.mode = modeList
	return m.start(&a)
}
