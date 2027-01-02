package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"scuro/internal/app"
	"scuro/internal/term"
)

// uninstallCmd runs the uninstaller of a source or release-archive install.
// A package is removed with its package manager.
func uninstallCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	check := fs.Bool("check", false, "List what would be removed; change nothing")
	purge := fs.Bool("purge", false, "Also remove VMs, images, vaults, keys and settings")
	yes := fs.Bool("y", false, "Do not ask before a removal that keeps data")
	help := func(w io.Writer) {
		fmt.Fprint(w, usageOf("uninstall"))
		WriteFlags(w, fs)
	}
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || (*purge && *yes) {
		if errors.Is(err, flag.ErrHelp) {
			help(stdout)
			return 0
		}
		help(stderr)
		return 2
	}
	root, installed, err := app.ExecutableToolRoot()
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	if root == "/usr/libexec/scuro" {
		term.UIErr(stderr, "This Scuro was installed from a package",
			"Remove it with the package manager: sudo apt remove scuro, sudo dnf remove scuro or sudo pacman -R scuro")
		return 1
	}
	if os.Geteuid() == 0 {
		term.UIErr(stderr, "Run the uninstaller as a normal user. It asks for sudo when it needs it")
		return 1
	}
	if err := app.CheckToolFiles(root, installed, "packaging/uninstall.sh", "packaging/host-setup.sh", "packaging/ui.sh"); err != nil {
		term.UIErr(stderr, "Cannot use the uninstaller: "+term.ErrText(err),
			"Run sh packaging/uninstall.sh from a Scuro source directory or release archive")
		return 1
	}
	script := filepath.Join(root, "packaging", "uninstall.sh")
	argv := []string{"sh", script}
	if *check {
		argv = append(argv, "--check")
	}
	if *purge {
		argv = append(argv, "--purge")
	}
	if *yes {
		argv = append(argv, "--yes")
	}
	err = syscall.Exec("/bin/sh", argv, os.Environ())
	term.UIErr(stderr, "Cannot run "+script+": "+term.ErrText(err))
	return 1
}
