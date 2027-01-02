package imagebuild

import (
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"syscall"
	"time"

	"scuro/internal/policy"
	"scuro/internal/workload"
)

var builderPackageName = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]+$`)

const (
	builderSnapshotOrigin = "https://snapshot.debian.org/archive/debian/"
	builderSecurityOrigin = "https://snapshot.debian.org/archive/debian-security/"
)

// ResolveBuilderPreview checks the site's portable subset before any path in
// the spec is opened. Workloads are selected from the shipped recipes. A
// missing or unverifiable CPU kernel is reported in the plan, so the preview also works on a
// host without a usable selection. This entry point cannot start or publish an image.
func (b *Builder) ResolveBuilderPreview(s Spec) (*Resolved, error) {
	return b.resolveBuilder(s, true, false)
}

// ResolveBuilder checks the portable subset for a live isolated builder run.
// Unlike ResolveBuilderPreview, a verified signed CPU kernel is required.
func (b *Builder) ResolveBuilder(s Spec) (*Resolved, error) {
	return b.resolveBuilder(s, false, false)
}

// ResolveSaved checks the complete spec of an earlier build. It adds no defaults
// of this Scuro to it, so the packages and the archive date stay the same.
// With kernelPreview, a CPU kernel that cannot be used is only reported.
func (b *Builder) ResolveSaved(s Spec, kernelPreview bool) (*Resolved, error) {
	return b.resolveBuilder(s, kernelPreview, true)
}

func (b *Builder) resolveBuilder(s Spec, kernelPreview, complete bool) (*Resolved, error) {
	defaults, err := LoadDefaults(b.Root)
	if err != nil {
		return nil, err
	}
	if complete {
		defaults = Defaults{}
	}
	if b.Unpinned {
		return nil, errors.New("the isolated builder requires a pinned Debian snapshot")
	}
	s, err = portableBuilderSpec(s, defaults)
	if err != nil {
		return nil, err
	}
	workloadPath := s.Workload
	w, err := readBuilderWorkload(b.Root, workloadPath)
	if err != nil {
		return nil, err
	}
	// Keep the validated workload in memory and never forward a pathname to
	// the general source-build resolver or the assembler.
	s.Workload = ""
	r, err := b.resolve(&s, true, kernelPreview)
	if err != nil {
		return nil, err
	}
	if !kernelPreview && r.kernelInfo == nil {
		return nil, errors.New("the isolated builder requires a verified signed CPU kernel")
	}
	if r.kernelInfo != nil && !r.kernelInfo.Runs(s.Programs()) {
		err := fmt.Errorf("the signed CPU kernel %s cannot run programs for %s. Update it with scuro kernel update", r.kernelInfo.Version, s.Architecture)
		if !kernelPreview {
			return nil, err
		}
		r.KernelProblem = err.Error()
	}
	r.Spec.Workload = workloadPath
	r.BuilderWorkload = w
	r.BuilderSource = builderSnapshotOrigin + s.Snapshot + "/"
	if s.Release != "sid" && s.Release != "unstable" { // these have no suites for updates
		r.BuilderSecuritySource = builderSecurityOrigin + s.Snapshot + "/"
	}
	r.Needs.Vault = r.Needs.Vault || w.MachineRoot()
	r.Needs.Scratch = r.Needs.Scratch || len(w.WritablePaths) > 0
	return r, nil
}

// portableBuilderSpec makes paths from known workload names and normalizes
// the inputs that the builder will pass to apt. Unlike a source build, a
// portable spec cannot add files from the host or select a custom kernel.
func portableBuilderSpec(s Spec, d Defaults) (Spec, error) {
	if s.Kernel == "" {
		s.Kernel = "cpu"
	}
	if s.Kernel != "cpu" || s.NVIDIA != "" || s.System != nil {
		return Spec{}, errors.New("builder recipes require the signed CPU kernel and a native workload without GPU packages")
	}
	if len(s.Files) != 0 || len(s.Trees) != 0 {
		return Spec{}, errors.New("builder recipes cannot copy host files or trees")
	}
	if len(s.Repos) != 0 && !slices.Equal(s.Repos, []string{"main"}) {
		return Spec{}, errors.New("builder recipes use only the Debian main component")
	}
	if !ValidName(s.Name) {
		return Spec{}, errors.New("builder recipes need a valid image name (lowercase letters, digits, - and _)")
	}
	// Accept the existing shipped spelling as well as a short selector.
	switch s.Workload {
	case "", "base", "images/base/workload.json":
		s.Workload = "images/base/workload.json"
	case "workbench", "images/workbench/workload.json":
		s.Workload = "images/workbench/workload.json"
	default:
		return Spec{}, errors.New("builder workload must select base or workbench")
	}
	if s.LoginHome != "" && (s.LoginHome != "/scratch" || s.Workload != "images/workbench/workload.json") {
		return Spec{}, errors.New("builder login_home may only be /scratch with the workbench workload")
	}
	if s.Needs != nil && (len(s.Needs.Sources) != 0 || s.Needs.Login) {
		return Spec{}, errors.New("builder recipes cannot declare system download sources or a machine login")
	}
	if s.Release == "" {
		s.Release = d.Release
	}
	if s.Release == "" {
		return Spec{}, errors.New("builder recipes need a Debian release")
	}
	if s.Snapshot == "" {
		s.Snapshot = d.Snapshot
	}
	if _, err := time.Parse("20060102T150405Z", s.Snapshot); err != nil {
		return Spec{}, errors.New("builder recipes need a valid pinned snapshot such as 20261227T000000Z")
	}
	var packages []string
	var size int
	for _, name := range slices.Concat(d.Packages, s.Packages) {
		if len(name) > 128 || !builderPackageName.MatchString(name) {
			return Spec{}, fmt.Errorf("invalid builder package %q: use a Debian binary package name", name)
		}
		if !slices.Contains(packages, name) {
			packages = append(packages, name)
			size += len(name) + 1
		}
	}
	if len(packages) == 0 || len(packages) > 256 || size > 4096 {
		return Spec{}, errors.New("builder package set must contain 1 to 256 names and fit in 4096 bytes")
	}
	s.Packages = packages
	if err := s.Validate(); err != nil {
		return Spec{}, err
	}
	return s, nil
}

func readBuilderWorkload(root, path string) (*workload.File, error) {
	const limit = 64 << 10
	dir, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	f, err := dir.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("open shipped builder workload: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > limit {
		return nil, errors.New("builder workload must be a regular file of at most 64 KiB")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if len(data) > limit {
		return nil, errors.New("builder workload exceeds 64 KiB")
	}
	w, err := workload.Parse(data)
	if err != nil {
		return nil, err
	}
	if w.MachineRoot() || len(w.Modules)+len(w.ModuleParams)+len(w.VMPorts) != 0 || w.NvidiaNodes {
		return nil, errors.New("builder workload must run unprivileged without modules, NVIDIA devices or VM port mappings")
	}
	return w, nil
}

// BuilderVMPolicy defines the planned disposable build VM. The VM launcher
// must provide a fresh name and own the vault and instance for each job.
// User image-policy options are never applied to this VM.
func BuilderVMPolicy(name string) (*policy.Policy, error) {
	p := &policy.Policy{
		Version: policy.Version, Name: name,
		Image:     policy.Image{Name: "debian", MinTier: policy.TierNative, RollbackProtection: policy.RollbackRequired},
		Resources: policy.Resources{VCPUs: 2, MemoryMiB: 2048, VaultMiB: 6144},
		Boot:      policy.Boot{TPM: policy.TPMRequired},
		GPU:       policy.GPU{Mode: "none"},
		Network: policy.Network{
			HostExec: true, SecureChannel: policy.SecureRequired,
			Egress: []policy.EgressRule{
				{Host: "deb.debian.org", Ports: []int{443}, Access: policy.AccessReadOnly},
				{Host: "snapshot.debian.org", Ports: []int{443}, Access: policy.AccessReadOnly},
			},
		},
	}
	if err := policy.Validate(p); err != nil {
		return nil, err
	}
	return p, nil
}
