package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"scuro/internal/agent"
	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
	"scuro/internal/imagework"
	"scuro/internal/kernelstore"
	"scuro/internal/tpm"
)

// ImageProblems compares what the VM measured with the signed image build and
// kernel that the host started it with. Failing to make the comparison is a
// problem too: attest must not say "ok" about a check it did not do.
func ImageProblems(a *helperipc.Attestation, signed func(*helperipc.Attestation) (root, kernel string, err error)) []string {
	switch {
	case a.Instance == "" && a.Manifest == "": // the daemon of alpha 1
		return []string{"the running Scuro services are older than this command and do not say which image the VM booted, so its root filesystem and kernel were not compared. To restart the services, stop the VMs first, then run: sudo systemctl restart scuro-helper.service scuro.service"}
	case a.Image == "" || a.Manifest == "":
		return []string{"could not tell which image the VM booted, so its root filesystem and kernel were not compared (use -quote-only to skip this check)"}
	}
	root, kernel, err := signed(a)
	if err != nil {
		return []string{fmt.Sprintf("could not compare with image %s: %v (use -quote-only to skip this check)", a.Image, err)}
	}
	return MatchImage(a.Events, root, kernel)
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
		out = append(out, "the measured root filesystem is not the signed image's (dm-verity root hash differs)")
	}
	if !strings.Contains(" "+cmdline+" ", " scuro.kernel_sha256="+kernelSHA+" ") {
		out = append(out, "the measured kernel is not the signed one")
	}
	return out
}

// SignedBoot returns the root hash and the kernel hash of the boot that a
// describes, from files that a publisher this host trusts has signed.
func SignedBoot(a *helperipc.Attestation) (root, kernel string, err error) {
	return signedBoot(a, DefaultImagesDir, helperipc.DefaultImageKeysDir, kernelstore.Default())
}

func signedBoot(a *helperipc.Attestation, images, keysDir string, kernels *kernelstore.Store) (root, kernel string, err error) {
	keys, err := imagesig.LoadDir(keysDir, nil)
	if err != nil {
		return "", "", err
	}
	m, err := signedBuild(images, a.Image, a.Manifest, keys)
	if err != nil {
		return "", "", err
	}
	if a.KernelKind == "" {
		return m.Verity.RootHash, m.KernelSHA256, nil
	}
	// The policy starts the image with the kernel that this host selected.
	k, err := kernels.Retained(a.KernelKind, a.KernelSHA256)
	if err != nil {
		return "", "", err
	}
	return m.Verity.RootHash, k.KernelSHA256, nil
}

// signedBuild reads the manifest with this digest and checks its signature. An
// image that was replaced while the VM runs is in the copy that the helper keeps.
func signedBuild(images, name, digest string, keys []imagesig.PublicKey) (*Manifest, error) {
	dirs := []string{filepath.Join(images, name)}
	kept, err := filepath.Glob(filepath.Join(images, ".pins", imagework.Pin+"*"))
	if err != nil {
		return nil, err
	}
	for _, dir := range append(dirs, kept...) {
		data, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
		if err != nil {
			continue
		}
		if sum := sha256.Sum256(data); "sha256:"+hex.EncodeToString(sum[:]) != digest {
			continue
		}
		sig, err := os.ReadFile(filepath.Join(dir, "manifest.sig"))
		if err != nil {
			return nil, err
		}
		if _, err := imagesig.Verify(keys, name, data, sig); err != nil {
			return nil, err
		}
		var m Manifest
		if err := json.Unmarshal(data, &m); err != nil {
			return nil, err
		}
		return &m, nil
	}
	return nil, errors.New("the build that the VM started is not on this host")
}
