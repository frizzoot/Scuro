package app

import (
	"path/filepath"

	"scuro/internal/trust"
)

// FirewallPeersDir holds peers.json, whose hosts the ruleset opens by address
// and port (docs/peers.md).
const FirewallPeersDir = "/var/lib/scuro"

// TrustedTool resolves the same system paths and uses the host trust checks
// used for QEMU and the other programs a root process invokes.
func TrustedTool(name string) string {
	for _, dir := range []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"} {
		path, err := filepath.EvalSymlinks(filepath.Join(dir, name))
		if err == nil && trust.CheckProgram(path, 0) == nil {
			return path
		}
	}
	return ""
}
