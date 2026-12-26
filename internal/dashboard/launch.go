package dashboard

import (
	"fmt"

	"scuro/internal/app"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// What a VM gets for its image: the needs a signed image declares, added to
// a policy that lacks them (the New VM screen is in new_vm.go).

// nameTaken says whether a VM, running or saved, already has the name.
func (m *dashModel) nameTaken(name string) bool {
	if _, ok := app.VMOfName(m.allVMs, name); ok {
		return true
	}
	for _, v := range m.polLive {
		if v.Name == name {
			return true
		}
	}
	return false
}

// policyInternet is the internet access of a policy in a few words.
func policyInternet(p *policy.Policy) string {
	e := p.Network.Egress
	switch {
	case len(e) == 0:
		return "None"
	case len(e) == 1 && e[0].Host == "*":
		if e[0].Access == policy.AccessReadOnly {
			return "Any site, read-only"
		}
		return "Any site"
	}
	return fmt.Sprintf("%d %s", len(e), term.Plural(len(e), "destination", "destinations"))
}

// Sizes given to a VM whose image needs a vault or a scratch disk its policy
// does not give. The vault's size is asked (vaultSizes), 4 GiB first.
const (
	neededVaultMiB   = 4 << 10
	neededScratchMiB = 128
)

// vaultSizes are the choices for a vault the image needs, in MiB.
var vaultSizes = []int{4 << 10, 6 << 10, 8 << 10, 16 << 10, 32 << 10, 64 << 10}
