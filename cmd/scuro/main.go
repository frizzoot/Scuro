// Command scuro is the unprivileged host binary: CLI, dashboard, daemon and router.
// Privileged work is done by scuro-helper, a separate binary.
package main

import (
	"scuro/internal/cli"
	"scuro/internal/dashboard"
)

func main() {
	cli.RunDashboard = dashboard.Cmd
	cli.Main()
}
