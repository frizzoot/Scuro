package cli

import (
	"fmt"
	"io"
	"runtime"
	"slices"
	"strings"

	"scuro/internal/term"
)

// A host of Scuro runs Linux. Other systems get a scuro that builds from the
// same source, but only for the work that touches no host.

// onLinux is a variable for the tests.
var onLinux = runtime.GOOS == "linux"

// anywhere are the commands that touch no host: they print text or read the
// files that they are given.
var anywhere = []string{"completion", "help", "policy check", "version"}

// needsHost reports whether a command works with this computer as the host. An
// unknown command does not, so it gets the usual answer.
func needsHost(args []string) bool {
	if len(args) == 0 || !slices.ContainsFunc(commandTable, func(c commandSpec) bool { return c.path == args[0] }) {
		return false
	}
	return !slices.Contains(anywhere, args[0]) && !slices.Contains(anywhere, strings.Join(args[:min(2, len(args))], " "))
}

// needsLinux refuses a command before it looks for services that cannot exist here.
func needsLinux(args []string, stderr io.Writer) int {
	system := runtime.GOOS
	if system == "darwin" {
		system = "macOS"
	}
	term.UIErr(stderr, fmt.Sprintf("scuro %s needs a Linux host. This computer runs %s", args[0], system))
	return 1
}
