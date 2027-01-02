//go:build !linux

package cli

import "io"

func agentCmd(args []string, _ io.Reader, _, stderr io.Writer) int {
	return needsLinux(append([]string{"agent"}, args...), stderr)
}
