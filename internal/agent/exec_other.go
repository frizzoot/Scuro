//go:build !linux

package agent

import "errors"

func spawnProcess(execSpec) (*execProc, error) {
	return nil, errors.New("running commands is only implemented on Linux guests")
}
