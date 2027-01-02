package cli

import (
	"io"
	"sort"
	"strings"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// vaultsOnImage names the encrypted vaults whose key is sealed to a boot of
// image. Publishing a new release can put those boots below the image floor.
func vaultsOnImage(vaults []helperipc.VaultInfo, image string) []string {
	var names []string
	for _, v := range vaults {
		if v.Mode == helperipc.VaultSealed && !v.Empty && v.Boot != nil && v.Boot.Image == image {
			names = append(names, v.Name)
		}
	}
	sort.Strings(names)
	return names
}

// warnVaultsOnImage says, before a build replaces image, which vaults depend
// on the installed one. It is a forecast only: without a running daemon it
// says nothing, and the start of a VM checks again with the real boot.
func warnVaultsOnImage(w io.Writer, image string) {
	resp, err := daemon.Call(app.DaemonSocket, helperipc.Request{Op: helperipc.OpVaults})
	if err != nil || resp.Error != "" {
		return
	}
	names := vaultsOnImage(resp.Vaults, image)
	if len(names) == 0 {
		return
	}
	noun, verb := "vault", "is"
	if len(names) > 1 {
		noun, verb = "vaults", "are"
	}
	term.UIWarn(w, "The %s %s %s sealed to a build of %s. After a new build is installed, the VMs cannot start until their vaults are upgraded", noun, strings.Join(names, ", "), verb, image)
}
