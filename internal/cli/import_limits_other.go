//go:build !linux

package cli

import (
	"fmt"
	"os"
)

func runImportTool([]string) int {
	fmt.Fprintln(os.Stderr, "resource-limited disk import requires Linux")
	return 126
}
