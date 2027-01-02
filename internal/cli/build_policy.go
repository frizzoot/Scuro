package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"scuro/internal/app"
	"scuro/internal/gpu"
	"scuro/internal/helperipc"
	"scuro/internal/imagebuild"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// policyAnswers are the choices that make a policy, in the same syntax as the
// flags, so questions and flags fill the same thing.
type policyAnswers struct {
	active  bool // a policy is wanted
	VCPUs   int
	Memory  int // MiB
	Scratch int // MiB
	// ScratchEncryption is the policy's resources.scratch_encryption: "" (on,
	// the default), "required" or "off_insecure".
	ScratchEncryption string
	// TPM is the policy's boot.tpm: "" (on when possible, the default),
	// "required" or "off_insecure".
	TPM string
	GPU []string
	// GPUCard is the policy's gpu.card ("auto" or an address); it replaces
	// GPU when set.
	GPUCard string
	// Read and Full are the Internet rules, as HOST:PORT[,PORT] (and
	// CIDR:PORT[,PORT] for Full), with read-only and with full access.
	Read    []string
	Full    []string
	Routes  []string // NAME:PORT
	Listen  []string // PORT:FROM[,FROM]
	Volumes []string // NAME[:MOUNT]
	base    *policy.Policy
	from    string // where base is from, as -policy-from takes it
}

// What a build does about the policy of its image, in the words of a preview.
const (
	policyWrite    = "write"
	policyReuse    = "reuse"    // there is one
	policyTemplate = "template" // the build writes none, but with -y it writes this one
	policyNone     = "none"
)

// policyPlan is what a build does about the policy of its image. The preview, the
// summary, the build and the command that repeats it use the same plan.
type policyPlan struct {
	action  string
	path    string         // of the policy, or of the one in the recipe
	policy  *policy.Policy // nil when there is none, or one is reused
	answers policyAnswers  // what made the policy
	asked   bool           // the answers are from questions
}

// policyFlags are the flags that make a policy.
type policyFlags struct {
	from                                             string
	vcpus, memory, scratch                           int
	plainScratch, noTPM, requireTPM                  bool
	gpuCard                                          string
	gpuDevices, read, full, routes, listens, volumes []string
}

// any reports whether one of the flags is there.
func (f policyFlags) any() bool { return !reflect.DeepEqual(f, policyFlags{}) }

// shippedPolicy is the policy of the recipe with this spec file in root, or "". None
// of these policies has a GPU, so they do not fit an image with an NVIDIA driver.
func shippedPolicy(root, specPath string, spec *imagebuild.Spec) string {
	specPath, err := filepath.Abs(specPath)
	dir := filepath.Dir(specPath)
	if err != nil || spec.NVIDIA != "" || filepath.Base(specPath) != "spec.json" || filepath.Dir(dir) != filepath.Join(root, "images") {
		return ""
	}
	path := filepath.Join(dir, "policy.json")
	if _, err := os.Stat(path); err != nil {
		return ""
	}
	return path
}

// writtenPolicy is the policy that a build of spec writes without questions: the
// one of the recipe or a default one, changed by the flags.
func writtenPolicy(spec *imagebuild.Spec, f policyFlags, shipped string) (policyPlan, error) {
	a := policyAnswers{active: true}
	from := f.from
	if from == "" {
		from = shipped
	}
	if from != "" {
		p, err := loadPolicyArg(from)
		if err != nil {
			return policyPlan{}, err
		}
		a = answersFromPolicy(p)
		a.from = from
	}
	if f.vcpus > 0 {
		a.VCPUs = f.vcpus
	}
	if f.memory > 0 {
		a.Memory = f.memory
	}
	if f.scratch > 0 {
		a.Scratch = f.scratch
	}
	if f.plainScratch {
		a.ScratchEncryption = policy.ScratchEncryptOff
	}
	switch {
	case f.noTPM && f.requireTPM:
		return policyPlan{}, errors.New("-insecure-no-tpm and -require-tpm contradict each other")
	case f.noTPM:
		a.TPM = policy.TPMOff
	case f.requireTPM:
		a.TPM = policy.TPMRequired
	}
	if f.gpuCard != "" || len(f.gpuDevices) > 0 {
		a.GPUCard, a.GPU = f.gpuCard, f.gpuDevices
	}
	a.Read = append(a.Read, f.read...)
	a.Full = append(a.Full, f.full...)
	a.Routes = append(a.Routes, f.routes...)
	a.Listen = append(a.Listen, f.listens...)
	a.Volumes = append(a.Volumes, f.volumes...)
	if spec.NVIDIA != "" && len(a.GPU) == 0 && a.GPUCard == "" {
		if len(detectGPU(gpu.Sysfs("/sys"), "/sys")) == 0 {
			return policyPlan{}, errors.New("the image needs a GPU, and this host has no supported one. " + gpu.Needs + ". For a policy of another host, pass -gpu-card ADDR")
		}
		a.GPUCard = policy.GPUCardAuto
	}
	a.setDefaults(spec.NVIDIA != "")
	return policyOfAnswers(spec.Name, a)
}

// policyOfAnswers is the plan to write the policy that the answers make.
func policyOfAnswers(name string, a policyAnswers) (policyPlan, error) {
	p, err := makePolicy(name, a)
	return policyPlan{action: policyWrite, path: filepath.Join(policyWriteDir(), name+".json"), policy: p, answers: a}, err
}

func (a *policyAnswers) setDefaults(gpuOn bool) {
	if a.VCPUs == 0 {
		a.VCPUs = 2
		if gpuOn {
			a.VCPUs = 4
		}
	}
	if a.Memory == 0 {
		a.Memory = 1024
		if gpuOn {
			a.Memory = 8192
		}
	}
}

// keepInternal gives a rule parsed from CIDR:PORT text back the internal
// setting that the text cannot carry, when the base policy has the same
// rule. The access level is never guessed: it comes from the list the rule
// is in.
func keepInternal(base *policy.Policy, r policy.EgressRule) policy.EgressRule {
	if base == nil || r.CIDR == "" {
		return r
	}
	for _, b := range base.Network.Egress {
		if b.CIDR == r.CIDR && b.Access == r.Access && fmtEgress(b) == fmtEgress(r) {
			r.Internal = b.Internal
			return r
		}
	}
	return r
}

func fmtEgress(r policy.EgressRule) string {
	h := r.Host
	if h == "" {
		h = r.CIDR
	}
	var ps []string
	for _, p := range r.Ports {
		ps = append(ps, strconv.Itoa(p))
	}
	return h + ":" + strings.Join(ps, ",")
}

func parseRoute(s string) (policy.Route, error) {
	to, port, ok := strings.Cut(s, ":")
	n, err := strconv.Atoi(port)
	if !ok || to == "" || err != nil {
		return policy.Route{}, fmt.Errorf("%q: write it as NAME:PORT, e.g. model-server:8080", s)
	}
	return policy.Route{To: to, Port: n}, nil
}

func parseListen(s string) (policy.Listen, error) {
	port, from, ok := strings.Cut(s, ":")
	n, err := strconv.Atoi(port)
	if !ok || err != nil || from == "" {
		return policy.Listen{}, fmt.Errorf("%q: write it as PORT:WHO, e.g. 8080:host,web ('host' is this machine)", s)
	}
	return policy.Listen{Port: n, From: strings.Split(from, ",")}, nil
}

func parseVolume(s string) policy.Volume {
	name, mount, ok := strings.Cut(s, ":")
	if !ok {
		mount = "/models"
	}
	return policy.Volume{Name: name, Mount: mount}
}

// answersFromPolicy turns an existing policy into answers, keeping the policy
// as the base so settings the questions don't cover (image tier, pid limit,
// connect rate) are kept.
func answersFromPolicy(p *policy.Policy) policyAnswers {
	a := policyAnswers{active: true, base: p, VCPUs: p.Resources.VCPUs, Memory: p.Resources.MemoryMiB,
		Scratch: p.Resources.ScratchMiB, ScratchEncryption: p.Resources.ScratchEncryption, TPM: p.Boot.TPM, GPU: append([]string(nil), p.GPU.Devices...), GPUCard: p.GPU.Card}
	for _, e := range p.Network.Egress {
		if e.Access == policy.AccessReadOnly {
			a.Read = append(a.Read, fmtEgress(e))
		} else {
			a.Full = append(a.Full, fmtEgress(e))
		}
	}
	for _, r := range p.Network.Routes {
		a.Routes = append(a.Routes, fmt.Sprintf("%s:%d", r.To, r.Port))
	}
	for _, l := range p.Network.Listen {
		a.Listen = append(a.Listen, fmt.Sprintf("%d:%s", l.Port, strings.Join(l.From, ",")))
	}
	for _, v := range p.Volumes {
		a.Volumes = append(a.Volumes, v.Name+":"+v.Mount)
	}
	return a
}

// makePolicy builds and validates the policy for an image.
func makePolicy(name string, a policyAnswers) (*policy.Policy, error) {
	var p policy.Policy
	if a.base != nil {
		p = *a.base
	}
	p.Version = policy.Version
	p.Name = name
	if p.Image.MinTier == "" {
		p.Image.MinTier = policy.TierNative
	}
	p.Resources.VCPUs, p.Resources.MemoryMiB, p.Resources.ScratchMiB = a.VCPUs, a.Memory, a.Scratch
	p.Resources.ScratchEncryption = a.ScratchEncryption
	p.Boot.TPM = a.TPM
	if a.GPUCard != "" || len(a.GPU) > 0 {
		p.GPU.Mode, p.GPU.Card, p.GPU.Devices = policy.GPUVFIO, a.GPUCard, a.GPU
	} else {
		p.GPU = policy.GPU{Mode: policy.GPUNone}
	}
	p.Network.Egress, p.Network.Routes, p.Network.Listen, p.Volumes = nil, nil, nil, nil
	for _, list := range []struct {
		rules  []string
		access string
	}{{a.Read, policy.AccessReadOnly}, {a.Full, policy.AccessFull}} {
		for _, s := range list.rules {
			r, err := app.ParseEgress(s)
			if err != nil {
				return nil, err
			}
			r.Access = list.access
			p.Network.Egress = append(p.Network.Egress, keepInternal(a.base, r))
		}
	}
	for _, s := range a.Routes {
		r, err := parseRoute(s)
		if err != nil {
			return nil, err
		}
		p.Network.Routes = append(p.Network.Routes, r)
	}
	for _, s := range a.Listen {
		l, err := parseListen(s)
		if err != nil {
			return nil, err
		}
		p.Network.Listen = append(p.Network.Listen, l)
	}
	for _, s := range a.Volumes {
		p.Volumes = append(p.Volumes, parseVolume(s))
	}
	// Round-trip through the real parser so a written file always passes
	// `scuro policy check`.
	data, err := json.MarshalIndent(&p, "", "  ")
	if err != nil {
		return nil, err
	}
	return policy.Parse(data)
}

func describeScratch(a policyAnswers) string {
	if a.Scratch == 0 {
		return "None"
	}
	switch a.ScratchEncryption {
	case policy.ScratchEncryptOff:
		return fmt.Sprintf("%d MiB, plain", a.Scratch)
	case policy.ScratchEncryptRequired:
		return fmt.Sprintf("%d MiB, encrypted, required", a.Scratch)
	}
	return fmt.Sprintf("%d MiB, encrypted", a.Scratch)
}

func describeTPM(a policyAnswers) string {
	switch a.TPM {
	case policy.TPMOff:
		return "Off"
	case policy.TPMRequired:
		return "On, required"
	}
	return "On if available"
}

func describePolicy(p *policy.Policy) string {
	row := func(k, v string) string { return fmt.Sprintf("  %-13s %s\n", k, term.Sentence(v)) }
	none := func(l []string) string {
		if len(l) == 0 {
			return "none"
		}
		return strings.Join(l, " ")
	}
	a := answersFromPolicy(p)
	gpuS := "none"
	if a.GPUCard != "" {
		gpuS = "card " + a.GPUCard
	} else if len(a.GPU) > 0 {
		gpuS = strings.Join(a.GPU, " ")
	}
	var b strings.Builder
	b.WriteString(row("CPU / Memory", fmt.Sprintf("%d cores, %d MiB", a.VCPUs, a.Memory)))
	b.WriteString(row("Scratch", describeScratch(a)))
	if p.Resources.VaultMiB > 0 {
		protection := "TPM-sealed"
		if p.Resources.VaultSeal == policy.VaultSealOff {
			protection = "unsealed"
		}
		b.WriteString(row("Vault", fmt.Sprintf("%d MiB, %s", p.Resources.VaultMiB, protection)))
	}
	b.WriteString(row("TPM", describeTPM(a)))
	b.WriteString(row("GPU", gpuS))
	b.WriteString(row("Read-Only", none(a.Read)))
	b.WriteString(row("Full Access", none(a.Full)))
	b.WriteString(row("May Call", none(a.Routes)))
	b.WriteString(row("Serves", none(a.Listen)))
	if p.Network.HostExec {
		b.WriteString(row("Host May Run", "commands and file copies"))
	}
	b.WriteString(row("Volumes", none(a.Volumes)))
	return strings.TrimRight(b.String(), "\n")
}

// equivalentPolicyFlags is the flags form of answers that started from no policy.
func equivalentPolicyFlags(a policyAnswers) []string {
	c := []string{fmt.Sprintf("-vcpus %d", a.VCPUs), fmt.Sprintf("-memory %d", a.Memory)}
	if a.Scratch > 0 {
		c = append(c, fmt.Sprintf("-scratch %d", a.Scratch))
	}
	if a.ScratchEncryption == policy.ScratchEncryptOff {
		c = append(c, "-insecure-plain-scratch")
	}
	switch a.TPM {
	case policy.TPMOff:
		c = append(c, "-insecure-no-tpm")
	case policy.TPMRequired:
		c = append(c, "-require-tpm")
	}
	if a.GPUCard != "" {
		c = append(c, "-gpu-card "+term.ShellWord(a.GPUCard))
	}
	for _, g := range a.GPU {
		c = append(c, "-gpu-device "+term.ShellWord(g))
	}
	for _, e := range a.Read {
		c = append(c, "-allow-read "+term.ShellWord(e))
	}
	for _, e := range a.Full {
		c = append(c, "-allow-full "+term.ShellWord(e))
	}
	for _, r := range a.Routes {
		c = append(c, "-route "+term.ShellWord(r))
	}
	for _, l := range a.Listen {
		c = append(c, "-listen "+term.ShellWord(l))
	}
	for _, v := range a.Volumes {
		c = append(c, "-volume "+term.ShellWord(v))
	}
	return c
}

// policyWriteDir is where new policies go. It is never $SCURO_POLICY_PATH,
// which often points into a source checkout.
func policyWriteDir() string {
	if home, err := os.UserHomeDir(); err == nil {
		return filepath.Join(home, ".config", "scuro", "policies")
	}
	return ""
}

// detectGPU finds the graphics cards that VMs can use and every non-bridge function in their
// IOMMU groups, which is what a passthrough policy has to list.
func detectGPU(sys gpu.Sysfs, sysRoot string) []string {
	ents, _ := os.ReadDir(filepath.Join(sysRoot, "bus", "pci", "devices"))
	seen := map[string]bool{}
	for _, e := range ents {
		d, err := sys.Info(e.Name())
		if err != nil || !d.Supported() {
			continue
		}
		members, err := sys.GroupMembers(d.Group)
		if err != nil {
			continue
		}
		for _, m := range members {
			if md, err := sys.Info(m); err == nil && !md.IsBridge() {
				seen[m] = true
			}
		}
	}
	var out []string
	for a := range seen {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}

type knownPolicy struct{ name, path string }

// knownPolicies lists policies that could be copied: the search directories,
// then the policies of the images in the source tree (images/NAME/policy.json
// and images/NAME/policy-*.json), by the name inside each file.
func knownPolicies(root string) []knownPolicy {
	seen := map[string]bool{}
	var out []knownPolicy
	for _, d := range app.PolicyDirs() {
		m, _ := filepath.Glob(filepath.Join(d, "*.json"))
		sort.Strings(m)
		for _, f := range m {
			if seen[f] {
				continue
			}
			seen[f] = true
			out = append(out, knownPolicy{strings.TrimSuffix(filepath.Base(f), ".json"), f})
		}
	}
	m, _ := filepath.Glob(filepath.Join(root, "images", "*", "policy*.json"))
	sort.Strings(m)
	for _, f := range m {
		if p, err := policy.Load(f); err == nil && !seen[f] {
			seen[f] = true
			out = append(out, knownPolicy{p.Name, f})
		}
	}
	return out
}

func volumeNames(dir string) []string {
	ents, _ := os.ReadDir(dir)
	var out []string
	for _, e := range ents {
		if e.IsDir() && policy.ValidName(e.Name()) { // not one that is being installed
			out = append(out, e.Name())
		}
	}
	return out
}

// askPolicy asks what the VM may do. It returns inactive answers when the user
// skips. root is the source tree, and shipped is the policy of the recipe or "". The
// rest comes from the environment.
func askPolicy(p *prompter, name string, spec *imagebuild.Spec, root, shipped string, templates []knownPolicy, detected, known []string) policyAnswers {
	p.heading("Now the policy: what may this VM do?",
		"A policy is a small file that limits a VM: its CPU and memory, the GPU, and what it can reach.\nAnything not listed is denied. `scuro create` uses the one with the same name as the image ("+name+").")
	opts := []option{{"create a new policy", "answer a few questions"}}
	usual := 0
	for i, k := range templates {
		opts = append(opts, option{"copy the policy " + k.name, relTo(root, k.path)})
		if k.path == shipped {
			usual = i + 1
		}
	}
	opts = append(opts, option{"skip for now", "write one later in a text editor (scuro help guide policy)"})
	idx, _ := p.choose(opts, usual, "", nil)
	if idx == len(opts)-1 {
		return policyAnswers{}
	}
	a := policyAnswers{active: true}
	if idx > 0 {
		pol, err := policy.Load(templates[idx-1].path)
		if err != nil {
			term.UIWarn(p.out, "%v. Starting a new policy", err)
		} else {
			a = answersFromPolicy(pol)
			a.from = templates[idx-1].path
			fmt.Fprintf(p.out, "\nCopied %s:\n%s\n\n", templates[idx-1].name, describePolicy(pol))
			// A client's policy copied for its server would route to itself.
			kept := a.Routes[:0]
			for _, r := range a.Routes {
				if rt, err := parseRoute(r); err == nil && rt.To == name {
					term.UINote(p.out, "Left out the route %s. It points to this VM", r)
					continue
				}
				kept = append(kept, r)
			}
			a.Routes = kept
			if _, err := makePolicy(name, a); err != nil {
				// e.g. a client's policy copied for its server routes to itself.
				term.UIWarn(p.out, "Copied as %s. The policy is not valid:\n%v\nChange it", name, err)
			} else if !p.yesNo("Change anything?", false) {
				return a
			}
		}
	}
	if a.base == nil {
		a.setDefaults(spec.NVIDIA != "")
		if len(detected) > 0 && spec.NVIDIA != "" {
			a.GPUCard = policy.GPUCardAuto
		}
		if spec.LoginHome != "" {
			a.Listen = []string{"22:host"}
		}
	}
	for tries := 0; tries < 5; tries++ {
		askPolicyFields(p, &a, name, spec, detected, known)
		if _, err := makePolicy(name, a); err != nil {
			term.UIWarn(p.out, "The policy is not valid:\n%v", err)
			if p.eof {
				break
			}
			fmt.Fprintln(p.out, "Let's go through it again.")
			continue
		}
		return a
	}
	return policyAnswers{}
}

func askNumber(p *prompter, title, help string, choices []int, cur int, unit string) int {
	p.heading(title, help)
	var opts []option
	def := -1
	for _, c := range choices {
		opts = append(opts, option{fmt.Sprintf("%d %s", c, unit), ""})
		if c == cur {
			def = len(opts) - 1
		}
	}
	if def < 0 {
		opts = append(opts, option{fmt.Sprintf("%d %s", cur, unit), "current"})
		def = len(opts) - 1
	}
	idx, text := p.choose(opts, def, "type a number of "+unit, func(s string) error {
		if n := atoiSmall(s); n < 0 {
			return fmt.Errorf("%q is not a number", s)
		}
		return nil
	})
	if idx >= 0 {
		n, _ := strconv.Atoi(strings.Fields(opts[idx].label)[0])
		return n
	}
	n, _ := strconv.Atoi(text)
	return n
}

func askList(p *prompter, title, help, q string, cur []string, check func(string) error) []string {
	if len(cur) > 0 {
		help += "\nPress Enter to keep what is shown, or type none to clear it."
	}
	p.heading(title, help)
	for {
		got := strings.Fields(p.line(q, strings.Join(cur, " ")))
		if len(got) == 1 && strings.EqualFold(got[0], "none") {
			return nil
		}
		bad := false
		for _, g := range got {
			if err := check(g); err != nil {
				term.UIWarn(p.out, "%v", err)
				bad = true
				break
			}
		}
		if !bad || p.eof {
			return got
		}
	}
}

func askPolicyFields(p *prompter, a *policyAnswers, name string, spec *imagebuild.Spec, detected, known []string) {
	a.VCPUs = askNumber(p, "How many CPU cores should the VM get?", "More cores cost host capacity while it runs.", []int{1, 2, 4, 6, 8}, a.VCPUs, "cores")
	a.Memory = askNumber(p, "How much memory should it get?", "A GPU VM needs at least 512 MiB. Large model workloads usually need several GiB.",
		[]int{512, 1024, 2048, 4096, 8192, 16384}, a.Memory, "MiB")
	a.Scratch = askNumber(p, "How big a scratch disk should it get?",
		"The scratch disk is the VM's writable space at /scratch. It starts empty on every run and is deleted when the VM stops.\n0 means none.",
		[]int{0, 1024, 4096, 8192, 32768}, a.Scratch, "MiB")
	if a.Scratch > 0 {
		p.heading("Encrypt the scratch disk?",
			"Recommended. The VM encrypts it with a new key on every run, and the key never leaves the VM's memory,\n"+
				"so nobody can read these files from the disk of this host, also after the VM stops.\n"+
				"It costs a little CPU (the processor's AES instructions do the work).")
		plain := !p.yesNo("Encrypt it?", a.ScratchEncryption != policy.ScratchEncryptOff)
		switch {
		case plain:
			a.ScratchEncryption = policy.ScratchEncryptOff
			term.UIWarn(p.out, "The scratch disk is not encrypted. Data that the VM writes there is stored in plain text on this host")
		case a.ScratchEncryption == policy.ScratchEncryptOff:
			a.ScratchEncryption = ""
		}
	}

	if spec.NVIDIA != "" || len(a.GPU) > 0 || a.GPUCard != "" {
		p.heading("Which GPU does it get?", "\"auto\" is the card of this host, or the one that was taken for VMs if there are several. A card's address\npasses that card with its audio. A list of addresses passes exactly those functions.")
		if len(detected) > 0 {
			fmt.Fprintf(p.out, "Scuro found: %s\n", strings.Join(detected, " "))
		} else {
			fmt.Fprintln(p.out, "Scuro found no supported GPU on this machine. "+gpu.Needs+".")
		}
		current := strings.Join(a.GPU, " ")
		if a.GPUCard != "" {
			current = a.GPUCard
		}
		a.GPUCard, a.GPU = gpuAnswer(strings.Fields(p.line("auto, a card address, or PCI addresses", current)))
	}

	a.Read = askList(p, "Which Internet hosts may it read from?",
		"Read-only: only GET, HEAD and OPTIONS requests pass. Nothing by default. Write HOST:PORT, for example\npackages.example.org:443 or *.pypi.org:443. Separate several ports with commas.",
		"Hosts, separated by spaces (Enter for none)", a.Read, func(s string) error {
			r, err := app.ParseEgress(s)
			if err == nil && r.CIDR != "" {
				err = errors.New("read-only access needs a host name, not an address range")
			}
			return err
		})
	a.Full = askList(p, "Which Internet hosts may it fully connect to?",
		"Full access: any request, and the router cannot read it. Nothing by default. Write HOST:PORT or CIDR:PORT.\n*:PORT gives full access to any public site, so the VM can send data anywhere. Only TCP is allowed. The DNS of the host is not used.",
		"Hosts, separated by spaces (Enter for none)", a.Full, func(s string) error { _, err := app.ParseEgress(s); return err })

	help := "Write NAME:PORT, e.g. other-vm:8080. The other VM must also list this one in its policy's listen rules.\nA VM that only serves others needs none: press Enter."
	var others []string
	for _, k := range known {
		if k != name {
			others = append(others, k)
		}
	}
	if len(others) > 0 {
		help += "\nKnown VMs: " + strings.Join(others, ", ")
	}
	a.Routes = askList(p, "Which other VMs may it call?", help, "VMs, separated by spaces (Enter for none)", a.Routes,
		func(s string) error {
			r, err := parseRoute(s)
			if err == nil && r.To == name {
				err = fmt.Errorf("%s is this VM. A VM cannot call itself (its own ports are under the next question)", name)
			}
			return err
		})

	a.Listen = askList(p, "Which ports does it serve, and to whom?",
		"Write PORT:WHO, e.g. 8080:host,web. 'host' means this machine, via `scuro forward` or `scuro ssh`.\nFor ssh login use 22:host.",
		"Ports, separated by spaces (Enter for none)", a.Listen, func(s string) error { _, err := parseListen(s); return err })

	if vols := volumeNames(helperipc.DefaultVolumesDir); len(vols) > 0 {
		a.Volumes = askList(p, "Should it get a read-only data volume?",
			"Installed volumes: "+strings.Join(vols, ", ")+". Write NAME to mount it at /models, or NAME:/data.",
			"Volumes, separated by spaces (Enter for none)", a.Volumes, func(s string) error { return nil })
	}
}

// gpuAnswer reads the GPU question's answer: "auto" or one address names a
// card (the helper adds the card's other functions); several addresses are
// passed exactly as given.
func gpuAnswer(fields []string) (card string, devices []string) {
	if len(fields) == 1 {
		return fields[0], nil
	}
	return "", fields
}
