package helper

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"scuro/internal/imagesig"
	"scuro/internal/policy"
	"scuro/internal/strictjson"
	"scuro/internal/vm"
)

// VolumeManifestVersion is the only volume manifest version accepted.
const VolumeManifestVersion = 1

// volumeManifest describes <volumes>/<name>/volume.raw. The verity root hash
// pins every byte of the data, and the signature pins the manifest.
type volumeManifest struct {
	Version int `json:"version"`
	Verity  struct {
		DataBlocks uint64 `json:"data_blocks"`
		RootHash   string `json:"root_hash"`
		Salt       string `json:"salt"`
	} `json:"verity"`
	// Driver is set on a GPU driver volume (images/gpu/build-driver.sh), so
	// a policy's gpu.driver "auto" can pick one without mounting it.
	Driver *DriverMeta `json:"driver,omitempty"`
}

// DriverMeta describes a GPU driver volume. The guest checks the same facts
// again from the volume's own driver.json.
type DriverMeta struct {
	Vendor  string `json:"vendor"`
	Version string `json:"version"`
	// Revision counts what Scuro itself puts into a volume of one driver
	// version, such as the wipe tool.
	Revision     int    `json:"revision,omitempty"`
	KernelSHA256 string `json:"kernel_sha256"`
	// Devices lists the PCI device IDs the volume's firmware covers, each
	// an ID ("0x2484") or an inclusive range ("0x2200-0x2fff"). Empty: every
	// card of the vendor.
	Devices []string `json:"devices,omitempty"`
}

// LoadVolume resolves a data volume by name, with the same ownership and
// signature checks as images. Nothing in the manifest is read before the
// signature checks out.
func LoadVolume(volumesDir, name, mount string, requireRoot bool, keys []imagesig.PublicKey) (*vm.Volume, error) {
	v, _, err := loadVolume(volumesDir, name, mount, requireRoot, keys)
	return v, err
}

func loadVolume(volumesDir, name, mount string, requireRoot bool, keys []imagesig.PublicKey) (*vm.Volume, *volumeManifest, error) {
	if !policy.ValidName(name) {
		return nil, nil, fmt.Errorf("volume: bad name %q", name)
	}
	dir := filepath.Join(volumesDir, name)
	for _, d := range []string{volumesDir, dir} {
		if err := checkOwned(d, true, requireRoot); err != nil {
			return nil, nil, fmt.Errorf("volume %s: %w", name, err)
		}
	}
	data, err := readOwned(filepath.Join(dir, "manifest.json"), 64<<10, requireRoot)
	if err != nil {
		return nil, nil, fmt.Errorf("volume %s: %w", name, err)
	}
	sig, err := readOwned(filepath.Join(dir, "manifest.sig"), imagesig.MaxSignatureFile, requireRoot)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("volume %s is not signed", name)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("volume %s: %w", name, err)
	}
	if _, err := imagesig.VerifyVolume(keys, name, data, sig); err != nil {
		return nil, nil, fmt.Errorf("volume %s: %w", name, err)
	}
	var m volumeManifest
	if err := strictjson.Stored(data, &m); err != nil {
		return nil, nil, fmt.Errorf("volume %s: manifest: %w", name, err)
	}
	if m.Version != VolumeManifestVersion {
		return nil, nil, fmt.Errorf("volume %s: %w", name, cmp.Or(strictjson.Version(m.Version, VolumeManifestVersion), fmt.Errorf("manifest version %d unsupported", m.Version)))
	}
	file := filepath.Join(dir, "volume.raw")
	if err := checkOwned(file, false, requireRoot); err != nil {
		return nil, nil, fmt.Errorf("volume %s: %w", name, err)
	}
	st, err := os.Stat(file)
	if err != nil {
		return nil, nil, err
	}
	// Data blocks plus the verity superblock, at the least. dm-verity checks
	// the rest; this only turns a truncated file into a clear error.
	if m.Verity.DataBlocks == 0 || uint64(st.Size())/4096 <= m.Verity.DataBlocks {
		return nil, nil, fmt.Errorf("volume %s: volume.raw is smaller than its manifest says", name)
	}
	return &vm.Volume{
		Name: name, Mount: mount, File: file,
		Verity: vm.Verity{DataBlocks: m.Verity.DataBlocks, RootHash: m.Verity.RootHash, Salt: m.Verity.Salt},
	}, &m, nil
}
