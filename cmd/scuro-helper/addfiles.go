//go:build linux

package main

import (
	"errors"
	"flag"
	"io"

	"scuro/internal/imagefiles"
)

// addFiles adds the files of an image spec to the root tree of an image build.
// The plan comes on standard input. Like inventory, it is a step of a build:
// it runs no code from the image.
func addFiles(args []string, stdin io.Reader) error {
	fs := flag.NewFlagSet("add-files", flag.ContinueOnError)
	root := fs.String("root", "", "root tree of the image that is being built, never /")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *root == "" || fs.NArg() != 0 {
		return errors.New("usage: scuro-helper add-files -root BUILD_ROOT < PLAN")
	}
	plan, err := imagefiles.Read(stdin)
	if err != nil {
		return err
	}
	return imagefiles.Add(*root, plan)
}
