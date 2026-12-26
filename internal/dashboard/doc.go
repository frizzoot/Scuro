// Package dashboard is the terminal dashboard, scuro dashboard. It reads and
// changes VMs through internal/app, the same actions the commands use, and
// draws with internal/term. cmd/scuro hands it to the command line at start,
// so that internal/cli does not import it.
package dashboard
