package cli

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"scuro/internal/app"
	"scuro/internal/arch"
	"scuro/internal/helper"
	"scuro/internal/helperipc"
	"scuro/internal/imagebuild"
	"scuro/internal/policy"
	"scuro/internal/term"
	"scuro/internal/workload"
)

type buildRecipe struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

func listBuildRecipes(rootArg string, asJSON bool, out, errOut io.Writer) error {
	root, err := findSourceRoot(rootArg)
	if err != nil {
		if rootArg != "" || !imagebuild.HasPackageDefaults(packageDir) {
			return err
		}
		root = packageDir
	}
	var recipes []buildRecipe
	for _, name := range specNames(root) {
		spec, err := imagebuild.LoadSpec(filepath.Join(root, "images", name, "spec.json"))
		if err != nil || spec.Name != name || spec.Validate() != nil {
			continue
		}
		description := "Recipe for " + name
		switch name {
		case "base":
			description = "Small Debian image that demonstrates scoped network access"
		case "workbench":
			description = "Debian workspace with Python, Git and command-line tools"
		case "debian":
			description = "Debian machine with a persistent vault"
		}
		recipes = append(recipes, buildRecipe{name, description})
	}
	if asJSON {
		if writeJSON(out, errOut, "recipes", recipes) != 0 {
			return errors.New("cannot write the recipe list")
		}
		return nil
	}
	rows := make([][2]string, 0, len(recipes))
	for _, r := range recipes {
		rows = append(rows, [2]string{r.Name, r.Description})
	}
	term.UIRows(out, rows...)
	return nil
}

type previewKernel struct {
	Kind         string   `json:"kind"`
	Version      string   `json:"version"`
	Release      uint64   `json:"release"`
	Architecture string   `json:"architecture"`
	SHA256       string   `json:"sha256"`
	EROFSZip     []string `json:"erofs_zip"`
	Programs     []string `json:"programs"` // other processors, whose programs it can run with a translator
}

type previewWorkload struct {
	Argv      []string `json:"argv"`
	UID       int      `json:"uid"`
	GID       int      `json:"gid"`
	LoginHome string   `json:"login_home"`
}

type previewPolicy struct {
	Action string         `json:"action"`
	Path   string         `json:"path,omitempty"`
	Policy *policy.Policy `json:"policy,omitempty"`
}

type previewSigning struct {
	KeyPresent     bool   `json:"key_present"`
	TrustedForName bool   `json:"trusted_for_name"`
	SignerID       string `json:"signer_id"`
	EnrollHint     string `json:"enroll_hint"`
}

type buildPreview struct {
	Name, Backend, Architecture, Programs, Release, Snapshot string
	BackendAvailable, Install                                bool
	SavesRecipe                                              bool // the build can be repeated from its record
	SourceDateEpoch                                          int64
	BuilderSource, BuilderSecuritySource                     string
	BuilderPolicy                                            *policy.Policy
	Packages, Warnings                                       []string
	Kernel                                                   previewKernel
	Compression, Requested                                   string
	kernelUnavailable                                        bool
	Signing                                                  previewSigning
	Workload                                                 previewWorkload
	Policy                                                   previewPolicy
}

func (p buildPreview) write(out, errOut io.Writer) error {
	// Host-tool support is checked during assembly. A supported kernel mode
	// is part of the build plan. Warn only when a verified kernel lacks support
	// (avoid duplicating a warning when no verified kernel is available at all).
	if !p.kernelUnavailable && p.Compression == "none" && p.Requested != "none" {
		p.Warnings = append(slices.Clone(p.Warnings),
			fmt.Sprintf("Using uncompressed EROFS because the selected kernel has no verified %s support", p.Requested))
	}
	fields := map[string]any{
		"name": p.Name, "backend": p.Backend, "backend_available": p.BackendAvailable,
		"architecture": p.Architecture, "programs": p.Programs, "install": p.Install, "release": p.Release, "snapshot": p.Snapshot, "source_date_epoch": p.SourceDateEpoch,
		"packages": p.Packages, "kernel": p.Kernel, "compression": p.Compression,
		"compression_requested": p.Requested, "signing": p.Signing, "workload": p.Workload,
		"policy_preview": p.Policy, "warnings": p.Warnings, "saves_recipe": p.SavesRecipe,
	}
	if p.BuilderSource != "" {
		fields["builder_source"] = p.BuilderSource
		if p.BuilderSecuritySource != "" {
			fields["builder_security_source"] = p.BuilderSecuritySource
		}
		fields["builder_policy"] = p.BuilderPolicy
	}
	if writeJSONObject(out, errOut, fields) != 0 {
		return errors.New("cannot write the build preview")
	}
	return nil
}

func buildBackend(packaged bool, spec *imagebuild.Spec) string {
	if spec.System != nil {
		return "debootstrap"
	}
	if packaged {
		return "builder"
	}
	return "mkosi"
}

func compressionPreviewText(r *imagebuild.Resolved, requested string) string {
	codec := r.PreviewCompression(requested)
	if requested == "none" {
		return "none"
	}
	if codec == "none" {
		return fmt.Sprintf("none (no verified %s support in the selected kernel)", requested)
	}
	return codec + " (subject to host mkfs.erofs support)"
}

func makeBuildPreview(b *imagebuild.Builder, r *imagebuild.Resolved, keyPath string, packaged bool, builderReason string, plan policyPlan) (buildPreview, error) {
	d, err := imagebuild.LoadDefaults(b.Root)
	if err != nil {
		return buildPreview{}, err
	}
	s := &r.Spec
	p := buildPreview{
		Name: s.Name, Architecture: arch.Host(), Programs: cmp.Or(s.Programs(), arch.Host()), Backend: buildBackend(packaged, s), BackendAvailable: !packaged, Install: b.Install,
		Release: d.Release, Snapshot: d.Snapshot, SourceDateEpoch: d.SourceDateEpoch,
		Packages: []string{}, Warnings: []string{}, Requested: b.Compression, Compression: r.PreviewCompression(b.Compression),
		Kernel: previewKernel{Kind: "custom", EROFSZip: []string{}, Programs: []string{}}, Policy: previewPolicy{plan.action, plan.path, plan.policy},
	}
	if s.Release != "" {
		p.Release = s.Release
	}
	if s.Snapshot != "" {
		p.Snapshot = s.Snapshot
		if t, err := time.Parse("20060102T150405Z", s.Snapshot); err == nil {
			p.SourceDateEpoch = t.Unix()
		}
	}
	if b.Unpinned {
		p.Snapshot, p.SourceDateEpoch = "", 0
		p.Warnings = append(p.Warnings, "The build uses the live archive and is not reproducible")
	}
	packages := slices.Concat(d.Packages, s.Packages)
	if r.BuilderSource != "" {
		packages = s.Packages // the portable resolver already pinned and validated this list
	}
	if s.System != nil {
		packages = s.System.Packages
		p.SourceDateEpoch = 0 // the debootstrap backend does not use the mkosi timestamp
	}
	for _, pkg := range packages {
		if !slices.Contains(p.Packages, pkg) {
			p.Packages = append(p.Packages, pkg)
		}
	}
	if info := r.KernelInfo(); info != nil {
		p.Kernel = previewKernel{
			Kind: info.Kind, Version: info.Version, Release: info.Release, Architecture: info.Architecture,
			SHA256: info.KernelSHA256, EROFSZip: append([]string{}, info.EROFSZip...), Programs: append([]string{}, info.Programs...),
		}
	}
	if r.BuilderSource != "" {
		p.Backend, p.BackendAvailable, p.BuilderSource = "builder", true, r.BuilderSource
		p.BuilderSecuritySource = r.BuilderSecuritySource
		p.BuilderPolicy, err = imagebuild.BuilderVMPolicy("scuro-builder")
		if err != nil {
			return p, err
		}
		if r.KernelProblem != "" {
			p.Kernel.Kind = "cpu"
			p.kernelUnavailable = true
			p.Warnings = append(p.Warnings, r.KernelProblem)
		}
	} else if !p.BackendAvailable {
		if builderReason != "" {
			p.Warnings = append(p.Warnings, builderReason)
		} else {
			p.Warnings = append(p.Warnings, imagebuild.ErrPreviewOnly.Error())
		}
	}
	if len(s.Files)+len(s.Trees) > 0 || s.System != nil && s.System.Tree != "" {
		p.Warnings = append(p.Warnings, "The spec supplies local files or trees. Review these inputs before building")
	}

	w := r.BuilderWorkload
	if w == nil {
		workloadPath := r.Workload
		if workloadPath == "" {
			if packaged {
				workloadPath = filepath.Join(b.Root, "images", "base", "workload.json")
			} else {
				workloadPath = filepath.Join(b.Root, imagebuild.MkosiDir, "mkosi.extra", "etc", "scuro", "workload.json")
			}
		}
		w, err = workload.Load(workloadPath)
		if err != nil {
			return p, err
		}
	}
	p.Workload = previewWorkload{w.Argv, w.UID, w.GID, s.LoginHome}

	if plan.action == policyReuse {
		if p.Policy.Policy, _, err = policy.Read(plan.path); err != nil {
			return p, err
		}
	}
	p.Signing = inspectBuildSigning(s.Name, keyPath)
	if b.Install && !p.Signing.TrustedForName {
		p.Warnings = append(p.Warnings, "Installation needs a signing key trusted for "+s.Name)
	}
	return p, nil
}

func inspectBuildSigning(name, path string) previewSigning {
	defaultKey := filepath.Join(app.DefaultKeyDir(), keyFile)
	isDefault := filepath.Clean(path) == defaultKey
	result := previewSigning{}
	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if isDefault {
			result.EnrollHint = "scuro image key-status -name " + name
		} else {
			result.EnrollHint = "Choose an existing private signing key"
		}
		return result
	case err != nil || !fi.Mode().IsRegular():
		result.EnrollHint = "Check access to the private signing key"
		return result
	}
	priv, err := loadSigningKey(path)
	if err != nil {
		result.EnrollHint = "Restore a usable private signing key"
		return result
	}
	defer priv.Destroy()
	result.KeyPresent, result.SignerID = true, priv.Public().ID
	keys, err := helper.ReadImageKeys(helperipc.DefaultImageKeysDir, true)
	if err != nil {
		result.EnrollHint = "Check the host image trust store"
		return result
	}
	result.TrustedForName = trustedForImage(priv, keys, name)
	if !result.TrustedForName {
		if isDefault {
			result.EnrollHint = "scuro image key-status -name " + name
		} else {
			result.EnrollHint = "Review the public key of this signer as root"
		}
	}
	return result
}
