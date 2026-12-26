package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"

	"scuro/internal/imagesig"
	"scuro/internal/policy"
	"scuro/internal/upgrade"
)

// DriverRevision is the revision of the driver volumes that this Scuro builds.
// REVISION in images/gpu/build-driver.sh explains it.
const DriverRevision = 1

// DriverVolume is one installed, signed GPU driver volume. The fields are the
// "driver" part of its manifest.
type DriverVolume struct {
	Name         string   `json:"-"`
	Vendor       string   `json:"vendor"`
	Version      string   `json:"version"`
	Revision     int      `json:"revision,omitempty"`
	KernelSHA256 string   `json:"kernel_sha256"`
	Devices      []string `json:"devices,omitempty"`
}

// ReadDriverVolumes lists the GPU driver volumes in dir that a key in keysDir
// signed. It is for display and planning: the helper verifies a volume again
// when a VM starts.
func ReadDriverVolumes(dir, keysDir string) []DriverVolume {
	keys, err := imagesig.LoadDir(keysDir, nil)
	if err != nil {
		return nil
	}
	ents, _ := os.ReadDir(dir)
	var out []DriverVolume
	for _, e := range ents {
		if !e.IsDir() || !policy.ValidName(e.Name()) {
			continue
		}
		data, err := ReadSmallFile(filepath.Join(dir, e.Name(), "manifest.json"), 64<<10)
		if err != nil {
			continue
		}
		sig, err := ReadSmallFile(filepath.Join(dir, e.Name(), "manifest.sig"), imagesig.MaxSignatureFile)
		if err != nil {
			continue
		}
		if _, err := imagesig.VerifyVolume(keys, e.Name(), data, sig); err != nil {
			continue
		}
		var m struct {
			Driver *DriverVolume `json:"driver"`
		}
		if json.Unmarshal(data, &m) != nil || m.Driver == nil {
			continue
		}
		m.Driver.Name = e.Name()
		out = append(out, *m.Driver)
	}
	return out
}

// olderDriver reports whether a has an older driver than b, or the same driver
// with older files of Scuro.
func olderDriver(a, b DriverVolume) bool {
	if upgrade.VersionLess(a.Version, b.Version) || upgrade.VersionLess(b.Version, a.Version) {
		return upgrade.VersionLess(a.Version, b.Version)
	}
	return a.Revision < b.Revision
}

// DriverInstalled reports whether one of the volumes has this NVIDIA driver for
// the kernel, with the files of Scuro that this Scuro builds.
func DriverInstalled(volumes []DriverVolume, version, kernelSHA string) bool {
	return slices.ContainsFunc(volumes, func(v DriverVolume) bool {
		return v.Vendor == "nvidia" && v.Version == version && v.Revision == DriverRevision && v.KernelSHA256 == kernelSHA
	})
}

// driverFacts finds the newest driver for the selected GPU kernel, and the
// newest one for another kernel.
func driverFacts(volumes []DriverVolume, kernelSHA string) upgrade.DriverFacts {
	var fits, other DriverVolume
	for _, v := range volumes {
		best := &other
		if v.KernelSHA256 == kernelSHA && kernelSHA != "" {
			best = &fits
		}
		if v.Vendor == "nvidia" && (best.Version == "" || olderDriver(*best, v)) {
			*best = v
		}
	}
	return upgrade.DriverFacts{
		Version: fits.Version, Other: other.Version, Default: DefaultNvidiaDriver,
		OldFiles: fits.Version != "" && fits.Revision < DriverRevision,
	}
}

// newerDriver reports whether a newer volume than the named one supports the
// same kernel and the same cards.
func newerDriver(volumes []DriverVolume, name string) bool {
	i := slices.IndexFunc(volumes, func(v DriverVolume) bool { return v.Name == name })
	if name == "" || i < 0 {
		return false
	}
	used := volumes[i]
	return slices.ContainsFunc(volumes, func(v DriverVolume) bool {
		return v.Vendor == used.Vendor && v.KernelSHA256 == used.KernelSHA256 && slices.Equal(v.Devices, used.Devices) &&
			olderDriver(used, v)
	})
}
