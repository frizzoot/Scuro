package upgrade

import "slices"

// ImageRebuild says whether the isolated builder can make an installed image again
// with the current kernel and guest agent.
type ImageRebuild struct {
	State RebuildState `json:"state"`
	// Recipe says what the image would be built from, for people.
	Recipe string `json:"recipe,omitempty"`
	// Problems are the reasons for a state other than Rebuildable.
	Problems []string `json:"problems,omitempty"`
	// Review is the digest of what a person reviews: the installed build,
	// everything that goes into the new one, which is the recipe, the kernel,
	// the guest agent and the signing key, the state, and the reasons for it.
	// scuro upgrade -review builds only if it is still the same.
	Review string `json:"review,omitempty"`
	// Snapshot is the archive date of the packages in the new build. It is the
	// one of the installed build, unless NewPackages is set. NewerSnapshot is a
	// later one that this Scuro has and that the build does not use.
	Snapshot      string `json:"snapshot,omitempty"`
	NewerSnapshot string `json:"newer_snapshot,omitempty"`
	NewPackages   bool   `json:"new_packages,omitempty"`
	// KernelSHA256 and AgentSHA256 go into the new build.
	KernelSHA256 string `json:"kernel_sha256,omitempty"`
	AgentSHA256  string `json:"agent_sha256,omitempty"`
	// Signer is the key that signs the new build.
	Signer string `json:"signer,omitempty"`
	// Changes compares the new build with the installed one. It is missing if
	// there is no recipe to build.
	Changes *RebuildChanges `json:"changes,omitempty"`
	// UsedBy names the VMs of this user with the image.
	UsedBy []string `json:"used_by,omitempty"`
}

// RebuildChanges is what a person compares before a rebuild.
type RebuildChanges struct {
	Kernel struct {
		Installed string `json:"installed"`
		New       string `json:"new"`
		Changes   bool   `json:"changes"` // also with the same version
	} `json:"kernel"`
	AgentChanges bool   `json:"agent_changes"`
	Debian       string `json:"debian"` // the release that the packages are from
	// Programs is the processor of the programs when it is not that of the VM.
	Programs string `json:"programs,omitempty"`
	// Packages are the ones that the recipe asks for, without what they need.
	// With Known, the saved recipe says what the installed build asked for, so
	// Added and Removed are the difference.
	Packages []string       `json:"packages"`
	Known    bool           `json:"packages_known"`
	Added    []string       `json:"added,omitempty"`
	Removed  []string       `json:"removed,omitempty"`
	Builder  RebuildBuilder `json:"builder"`
}

// Since compares the packages with the ones that the installed build asked for.
func (c *RebuildChanges) Since(installed []string) {
	without := func(from, names []string) []string {
		return slices.DeleteFunc(slices.Clone(from), func(name string) bool { return slices.Contains(names, name) })
	}
	c.Known, c.Added, c.Removed = true, without(c.Packages, installed), without(installed, c.Packages)
}

// RebuildBuilder is the temporary VM that makes the new build.
type RebuildBuilder struct {
	VCPUs     int      `json:"vcpus"`
	MemoryMiB int      `json:"memory_mib"`
	VaultMiB  int      `json:"vault_mib"`
	Reads     []string `json:"reads"` // the only hosts that it can read from
}

// RebuildState is a word of the JSON.
type RebuildState string

const (
	// Rebuildable: the saved recipe of exactly this build can be used.
	Rebuildable RebuildState = "rebuildable"
	// NeedsReview: there is a recipe, but it is not proven to be the one of
	// this build. A person must look at it first.
	NeedsReview RebuildState = "needs_review"
	// Blocked: something is missing on this host.
	Blocked RebuildState = "blocked"
)
