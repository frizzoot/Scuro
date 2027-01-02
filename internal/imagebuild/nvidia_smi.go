package imagebuild

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"

	"scuro/internal/guestpath"
	"scuro/internal/workload"
)

// checkNvidiaSMI looks at the final workload, after all file and workload
// overrides. Check the executable without running any program from the image.
func (b *Builder) checkNvidiaSMI(tree string) error {
	var data bytes.Buffer
	file := filepath.Join(tree, workload.Path)
	if err := b.Run.Run(Cmd{Argv: []string{"head", "-c", "65536", "--", file}, Sudo: true, Stdout: &data}); err != nil {
		return fmt.Errorf("read final workload: %w", err)
	}
	var w workload.File
	if err := json.NewDecoder(&data).Decode(&w); err != nil {
		return fmt.Errorf("read final workload: %w", err)
	}
	if len(w.Argv) == 0 || path.Base(w.Argv[0]) != "nvidia-smi" {
		return nil
	}

	root, err := os.OpenRoot(tree)
	if err != nil {
		return fmt.Errorf("open image root for nvidia-smi check: %w", err)
	}
	defer root.Close()
	// Native roots use --all-root, and their workloads run with non-root
	// UID/GID. Check the other execute bit on the binary and its directories.
	canSearch := func(_ string, info os.FileInfo) bool { return info.Mode()&0o001 != 0 }
	program := w.Argv[0]
	_, info, err := guestpath.Resolve(root, program, canSearch)
	if err != nil || !info.Mode().IsRegular() || !canSearch(program, info) {
		return fmt.Errorf("the workload runs %s, but the image has no executable there. Install the NVIDIA tools or select another workload", program)
	}
	return nil
}
