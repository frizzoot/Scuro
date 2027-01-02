package upgrade

// ImageRebuild says whether the isolated builder can make an installed image again
// with the current kernel and guest agent.
type ImageRebuild struct {
	State RebuildState `json:"state"`
	// Recipe says what the image would be built from, for people.
	Recipe string `json:"recipe,omitempty"`
	// Problems are the reasons for a state other than Rebuildable.
	Problems []string `json:"problems,omitempty"`
	// Inputs is the digest of everything that goes into the new build: the
	// recipe, the kernel, the guest agent and the signing key.
	Inputs string `json:"inputs,omitempty"`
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
