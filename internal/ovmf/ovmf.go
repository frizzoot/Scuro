// Package ovmf finds the host's UEFI firmware (the OVMF package) for imported
// guests that boot with UEFI. It only looks at file names.
package ovmf

import (
	"os"
	"path/filepath"
)

// Candidates are where distributions put the OVMF firmware: the code, then the
// empty variable store that goes with it. The first pair that exists wins. The
// non-Secure-Boot builds are used: Secure Boot needs SMM, which the minimal
// machine does not have.
var Candidates = [][2]string{
	{"/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd"},         // Debian, Ubuntu
	{"/usr/share/OVMF/OVMF_CODE.fd", "/usr/share/OVMF/OVMF_VARS.fd"},               // older Debian, Ubuntu
	{"/usr/share/edk2/ovmf/OVMF_CODE.fd", "/usr/share/edk2/ovmf/OVMF_VARS.fd"},     // Fedora
	{"/usr/share/edk2/x64/OVMF_CODE.4m.fd", "/usr/share/edk2/x64/OVMF_VARS.4m.fd"}, // Arch
	{"/usr/share/edk2-ovmf/x64/OVMF_CODE.fd", "/usr/share/edk2-ovmf/x64/OVMF_VARS.fd"},
	{"/usr/share/qemu/OVMF_CODE.fd", "/usr/share/qemu/OVMF_VARS.fd"},
}

// Find returns the firmware and variable store under root ("" for the real
// host), or empty strings when there is none.
func Find(root string) (code, vars string) {
	for _, c := range Candidates {
		a, errA := os.Stat(filepath.Join(root, c[0]))
		b, errB := os.Stat(filepath.Join(root, c[1]))
		if errA == nil && errB == nil && a.Mode().IsRegular() && b.Mode().IsRegular() {
			return c[0], c[1]
		}
	}
	return "", ""
}
