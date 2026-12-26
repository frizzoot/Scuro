package agent

import (
	"os"
	"strings"
)

// Where an agent that is not PID 1 finds the settings the host would have put
// on a Scuro guest's kernel command line. The first one with any scuro.*
// setting wins; they are never merged.
const (
	// FwCfgPath is a blob the host hands the guest through QEMU's fw_cfg
	// (-fw_cfg name=opt/scuro/agent,file=...), which needs no disk and no
	// network. It needs the guest kernel's qemu_fw_cfg module.
	FwCfgPath = "/sys/firmware/qemu_fw_cfg/by_name/opt/scuro/agent/raw"
	// ConfPath is a file in the guest, written by the installer.
	ConfPath = "/etc/scuro/agent.conf"
	// CmdlinePath is the kernel command line, when the host boots the VM's
	// kernel directly.
	CmdlinePath = "/proc/cmdline"
)

// HostConfig returns the scuro.* settings as one command-line style string
// and where they came from, or "" if none is set: the VM is not running under
// Scuro (or the host gave it no settings).
func HostConfig(paths ...string) (settings, source string) {
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if s := ScuroSettings(string(b)); s != "" {
			return s, p
		}
	}
	return "", ""
}

// ScuroSettings keeps the scuro.* words of s, dropping # comments.
func ScuroSettings(s string) string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		line, _, _ = strings.Cut(line, " #")
		for _, w := range strings.Fields(line) {
			if strings.HasPrefix(w, "scuro.") {
				out = append(out, w)
			}
		}
	}
	return strings.Join(out, " ")
}
