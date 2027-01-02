//go:build !linux

package helper

import (
	"errors"
	"fmt"
	"os/exec"
	"syscall"

	"scuro/internal/sandbox"
)

// confine refuses, so no program of a VM starts without its cgroup and sandbox.
func confine(*exec.Cmd, *syscall.Credential, int, *sandbox.Spec) error {
	return fmt.Errorf("helper: a VM needs Linux on this host: %w", errors.ErrUnsupported)
}
