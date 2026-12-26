package cli

import (
	"fmt"
	"io"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/kernelstore"
)

// consoleHint is the login line a started note shows for a console VM.
func consoleHint(v helperipc.VMInfo) string {
	if !v.Console {
		return ""
	}
	return "    login: scuro console " + v.Name
}

// bzImageVersion is the first word of the version a boot image carries.
func bzImageVersion(path string) (string, error) {
	info, err := kernelstore.Inspect(path)
	if err != nil {
		return "", err
	}
	return info.Version, nil
}

// writeKernelStatus is the status table without details.
func writeKernelStatus(w io.Writer, kernels []app.KernelInfo, images []app.ImageKernel, now time.Time) {
	writeKernelStatusView(w, kernels, images, now, false)
}

// sshConfigBlock is the ~/.ssh/config block with no login name or key.
func sshConfigBlock(self string, pin bool) string { return sshConfigBlockFor(self, pin, "", "") }

// healthOK reports whether a VM's health is good or not reported.
func healthOK(v helperipc.VMInfo) bool { return v.Health == helperipc.HealthOK || v.Health == "" }

// memPct is a VM's memory use as a percentage, or "-".
func memPct(v helperipc.VMInfo) string {
	if v.Stats == nil || v.Stats.MemTotalMiB <= 0 {
		return "-"
	}
	return fmt.Sprintf("%d%%", v.Stats.MemUsedMiB*100/v.Stats.MemTotalMiB)
}

// execJSON is the -json output of scuro exec, as tests decode it.
type execJSON struct {
	Name      string `json:"name"`
	ExitCode  int    `json:"exit_code"`
	TimedOut  bool   `json:"timed_out"`
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	Truncated bool   `json:"truncated"`
}
