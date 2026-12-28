// Command image-defaults writes the pinned defaults of the image builds as the
// JSON file that the packages install. It reads them from the mkosi config, so
// they are written down once.
//
// go run ./tools/release/image-defaults images/mkosi/mkosi.conf
package main

import (
	"fmt"
	"os"

	"scuro/internal/imagebuild"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "Usage: image-defaults MKOSI_CONF")
		os.Exit(2)
	}
	data, err := imagebuild.PackageDefaults(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
	os.Stdout.Write(data)
}
