package ociimport

import "scuro/internal/agent"

// Workload translates run settings without recorded ownership, so tests can
// check user and command resolution on a plain directory tree.
func (img *Image) Workload(root string) (*agent.Workload, []string, error) {
	return img.WorkloadWithOptions(root, WorkloadOptions{})
}
