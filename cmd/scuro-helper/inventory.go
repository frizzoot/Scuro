//go:build linux

package main

import (
	"flag"
	"fmt"
	"os"

	"scuro/internal/packageinventory"
)

// inventoryCommand records the dpkg metadata of a private image build root.
// It is a build-time step: it never runs image code or starts VMs.
func inventoryCommand(args []string) int {
	fs := flag.NewFlagSet("inventory", flag.ContinueOnError)
	root := fs.String("root", "", "private mkosi build root; never /")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *root == "" || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "Usage: scuro-helper inventory -root PRIVATE_BUILD_ROOT")
		return 2
	}
	data, err := packageinventory.Capture(*root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "scuro-helper:", err)
		return 1
	}
	if _, err := os.Stdout.Write(data); err != nil {
		fmt.Fprintln(os.Stderr, "scuro-helper:", err)
		return 1
	}
	return 0
}
