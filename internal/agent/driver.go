package agent

import (
	"fmt"
	"path"
	"strings"

	"scuro/internal/strictjson"
)

// DriverMount is where the host's GPU driver volume (policy gpu.driver) is
// mounted: read-only, dm-verity checked, its programs allowed to run.
const DriverMount = "/driver"

// DriverManifestPath is the driver volume's description of itself.
const DriverManifestPath = DriverMount + "/driver.json"

// Driver describes a GPU driver volume (images/gpu/build-driver.sh). The
// volume's signature and dm-verity root hash cover this file and every
// byte it names.
type Driver struct {
	Version int    `json:"version"`
	Vendor  string `json:"vendor"`
	Driver  string `json:"driver"`
	// KernelSHA256 is the GPU kernel the modules were built and signed for.
	KernelSHA256 string `json:"kernel_sha256"`
	// Modules are paths inside the volume, loaded in order.
	Modules []string `json:"modules"`
}

// Programs and libraries inside the volume.
const (
	driverLib      = DriverMount + "/lib"
	driverBin      = DriverMount + "/bin"
	driverFirmware = DriverMount + "/firmware"
	// DriverWipePath is the volume's VRAM wipe tool (images/gpu/vram-wipe.c).
	DriverWipePath = DriverMount + "/libexec/vram-wipe"
)

// ParseDriver checks a driver.json. kernelSHA is the booted kernel's hash
// from the command line, or "" when the host did not say.
func ParseDriver(data []byte, kernelSHA string) (*Driver, error) {
	var d Driver
	if err := strictjson.Unmarshal(data, &d); err != nil {
		return nil, fmt.Errorf("driver: %w", err)
	}
	if d.Version != 1 {
		return nil, fmt.Errorf("driver: version %d unsupported", d.Version)
	}
	if d.Vendor != "nvidia" {
		return nil, fmt.Errorf("driver: vendor %q unsupported", d.Vendor)
	}
	if d.Driver == "" || strings.Trim(d.Driver, "0123456789.") != "" {
		return nil, fmt.Errorf("driver: bad driver version %q", d.Driver)
	}
	if len(d.Modules) == 0 || len(d.Modules) > 8 {
		return nil, fmt.Errorf("driver: needs 1-8 modules, has %d", len(d.Modules))
	}
	for _, m := range d.Modules {
		if path.Clean(m) != m || !strings.HasPrefix(m, "modules/") || !strings.HasSuffix(m, ".ko") || strings.Contains(m, "..") {
			return nil, fmt.Errorf("driver: bad module path %q", m)
		}
	}
	if kernelSHA != "" && d.KernelSHA256 != kernelSHA {
		return nil, fmt.Errorf("driver %s was built for another kernel (%.12s), not the one booted (%.12s). Build the driver for this GPU kernel", d.Driver, d.KernelSHA256, kernelSHA)
	}
	return &d, nil
}

// ModulePaths are the driver's modules as absolute paths.
func (d *Driver) ModulePaths() []string {
	out := make([]string, len(d.Modules))
	for i, m := range d.Modules {
		out[i] = DriverMount + "/" + m
	}
	return out
}

// kernelSHAFromCmdline reads scuro.kernel_sha256, which the host sets.
func kernelSHAFromCmdline(cmdline string) string {
	for _, f := range strings.Fields(cmdline) {
		if v, ok := strings.CutPrefix(f, "scuro.kernel_sha256="); ok {
			return v
		}
	}
	return ""
}
