package app

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"scuro/internal/agent"
	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
	"scuro/internal/tpm"
)

// ImageProblems compares what the VM measured with the installed, signed image
// it booted. Failing to make the comparison is a problem too: attest must not
// say "ok" about a check it did not do.
func ImageProblems(ev []tpm.Event, img string, signed func(name string) (root, kernel string, err error)) []string {
	if img == "" {
		return []string{"could not tell which image the VM booted, so its root filesystem and kernel were not compared (use -quote-only to skip this check)"}
	}
	root, kernel, err := signed(img)
	if err != nil {
		return []string{fmt.Sprintf("could not compare with image %s: %v (use -quote-only to skip this check)", img, err)}
	}
	return MatchImage(ev, root, kernel)
}

// CheckEventOrder wants every boot measurement before the workload started.
func CheckEventOrder(ev []tpm.Event) []string {
	for i, e := range ev {
		if e.Name == agent.EventStart {
			if i+1 != len(ev) {
				return []string{fmt.Sprintf("%d measurement(s) were added after the workload started", len(ev)-i-1)}
			}
			return nil
		}
	}
	return []string{"the log has no workload-start entry: the record is incomplete"}
}

var rootHashRE = regexp.MustCompile(`root,,,ro,0 \d+ verity 1 /dev/vda /dev/vda \d+ \d+ \d+ \d+ sha256 ([0-9a-f]{64}) `)

// MatchImage compares the measured command line with the image's signed
// manifest: the dm-verity root hash it booted, and the kernel's hash.
func MatchImage(ev []tpm.Event, rootHash, kernelSHA string) []string {
	var cmdline string
	for _, e := range ev {
		if e.Name == agent.EventCmdline {
			cmdline = e.Value
		}
	}
	if cmdline == "" {
		return []string{"the kernel command line was not measured"}
	}
	var out []string
	if m := rootHashRE.FindStringSubmatch(cmdline); m == nil || m[1] != rootHash {
		out = append(out, "the measured root filesystem is not the installed image's (dm-verity root hash differs)")
	}
	if !strings.Contains(" "+cmdline+" ", " scuro.kernel_sha256="+kernelSHA+" ") {
		out = append(out, "the measured kernel hash is not the installed image's")
	}
	return out
}

// SignedImage reads an installed image's manifest, checks its signature
// against the host's trusted keys, and returns its root hash and kernel hash.
func SignedImage(name string) (root, kernel string, err error) {
	dir := filepath.Join(DefaultImagesDir, name)
	data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return "", "", err
	}
	sig, err := os.ReadFile(filepath.Join(dir, "manifest.sig"))
	if err != nil {
		return "", "", err
	}
	keys, err := imagesig.LoadDir(helperipc.DefaultImageKeysDir, nil)
	if err != nil {
		return "", "", err
	}
	if _, err := imagesig.Verify(keys, name, data, sig); err != nil {
		return "", "", err
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return "", "", err
	}
	return m.Verity.RootHash, m.KernelSHA256, nil
}
