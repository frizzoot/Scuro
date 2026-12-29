// Package agent is the guest side of Scuro: PID 1 inside every VM.
//
// It mounts the basic filesystems, brings up loopback, loads kernel
// modules the image lists, formats and mounts the scratch disk, starts the
// workload as an unprivileged user, proxies the workload's outbound
// connections to the host router over vsock, delivers VM-to-VM connections
// from the router to local ports, reaps orphans, and powers the VM off when
// the workload exits.
//
// What to run comes from /etc/scuro/workload.json inside the verity-
// protected image, not from the host, so a compromised host daemon cannot
// change what a signed image executes.
package agent

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"scuro/internal/strictjson"
)

// WorkloadPath is where the image declares its workload.
const WorkloadPath = "/etc/scuro/workload.json"

// Workload is the image's declaration of what to run.
type Workload struct {
	// WritablePaths are directories seeded from the image into ephemeral
	// scratch and bind-mounted nosuid,nodev,noexec before the workload starts.
	WritablePaths []string `json:"writable_paths,omitempty"`
	Argv          []string `json:"argv"`
	Env           []string `json:"env,omitempty"` // KEY=VALUE
	Dir           string   `json:"dir,omitempty"` // default "/"
	UID           int      `json:"uid"`           // must not be 0
	GID           int      `json:"gid"`
	// Modules are .ko paths loaded in order before the workload starts
	// (for example the NVIDIA open kernel modules).
	Modules []string `json:"modules,omitempty"`
	// ModuleParams are load-time options per module, keyed by the module file name
	// without ".ko" (for example "nvidia-drm": "modeset=1 fbdev=1").
	ModuleParams map[string]string `json:"module_params,omitempty"`
	// NvidiaNodes creates /dev/nvidia* device nodes after modules load.
	NvidiaNodes bool `json:"nvidia_nodes,omitempty"`
	// VMPorts opens local ports that reach other workloads through the router,
	// for programs that ignore proxy settings. The policy still decides.
	VMPorts []VMPort `json:"vm_ports,omitempty"`
	// Root is where the machine's root file system lives. Empty: the verified
	// image is the root and the workload runs hardened as UID/GID. RootVault:
	// on its first start the VM installs the system the image lists (see
	// system.go) into its vault, and from then on the vault is the root; the
	// workload is that system's first program and runs as root, without the
	// agent's hardening, so the machine behaves like a normal one (sudo,
	// apt). The VM and the policy the router enforces are the boundary.
	Root string `json:"root,omitempty"`
}

// RootVault is Workload.Root for a machine whose root is its vault.
const RootVault = "vault"

// MachineRoot reports whether the vault is this machine's root.
func (w *Workload) MachineRoot() bool { return w.Root == RootVault }

// VMPort makes 127.0.0.1:Local in this guest reach Port in the workload VM.
type VMPort struct {
	Local int    `json:"local"`
	VM    string `json:"vm"`
	Port  int    `json:"port"`
}

// LoadWorkload reads and validates a workload file.
func LoadWorkload(path string) (*Workload, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return nil, err
	}
	w, err := ParseWorkload(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return w, nil
}

// ParseWorkload validates the contents of a workload document.
func ParseWorkload(data []byte) (*Workload, error) {
	var w Workload
	if err := strictjson.Unmarshal(data, &w); err != nil {
		return nil, err
	}
	return &w, w.validate()
}

func (w *Workload) validate() error {
	var errs []error
	if err := ValidateWritablePaths(w.WritablePaths); err != nil {
		errs = append(errs, err)
	}
	if len(w.Argv) == 0 || !filepath.IsAbs(w.Argv[0]) {
		errs = append(errs, errors.New("workload: argv[0] must be an absolute path"))
	}
	switch w.Root {
	case "":
		if !validWorkloadID(w.UID) || !validWorkloadID(w.GID) {
			errs = append(errs, errors.New("workload: uid and gid must be between 1 and 4294967294. Root and the reserved all-ones ID are not allowed"))
		}
	case RootVault:
		// Said out loud in the file, so nobody reads it as a hardened workload.
		if w.UID != 0 || w.GID != 0 {
			errs = append(errs, errors.New(`workload: with "root": "vault" the workload is the machine's first program and runs as root. Set uid and gid to 0`))
		}
		if len(w.WritablePaths) > 0 {
			errs = append(errs, errors.New(`workload: writable_paths does not apply with "root": "vault". The whole root is writable`))
		}
	default:
		errs = append(errs, fmt.Errorf(`workload: root %q: the only choice is "vault"`, w.Root))
	}
	if w.Dir != "" && !filepath.IsAbs(w.Dir) {
		errs = append(errs, errors.New("workload: dir must be absolute"))
	}
	for _, e := range w.Env {
		k, _, ok := strings.Cut(e, "=")
		if !ok || k == "" || strings.ContainsAny(k, "\x00") {
			errs = append(errs, fmt.Errorf("workload: bad env entry %q", e))
		}
	}
	for _, m := range w.Modules {
		if !filepath.IsAbs(m) || !strings.HasSuffix(m, ".ko") {
			errs = append(errs, fmt.Errorf("workload: module %q must be an absolute .ko path", m))
		}
	}
	for name, p := range w.ModuleParams {
		if !moduleParamRE.MatchString(p) {
			errs = append(errs, fmt.Errorf("workload: module_params for %q: only letters, digits, spaces and _=,.- are allowed", name))
		}
		found := false
		for _, m := range w.Modules {
			found = found || strings.TrimSuffix(filepath.Base(m), ".ko") == name
		}
		if !found {
			errs = append(errs, fmt.Errorf("workload: module_params for %q, which is not in modules", name))
		}
	}
	seen := map[int]bool{1080: true, 3128: true} // the proxies
	for _, p := range w.VMPorts {
		if p.Local < 1 || p.Local > 65535 || p.Port < 1 || p.Port > 65535 {
			errs = append(errs, fmt.Errorf("workload: vm_ports: bad port in %+v", p))
		}
		if !validVolumeName(p.VM) {
			errs = append(errs, fmt.Errorf("workload: vm_ports: bad VM name %q", p.VM))
		}
		if seen[p.Local] {
			errs = append(errs, fmt.Errorf("workload: vm_ports: local port %d is taken", p.Local))
		}
		seen[p.Local] = true
	}
	return errors.Join(errs...)
}

// moduleParamRE limits module options to plain name=value words.
var moduleParamRE = regexp.MustCompile(`^[A-Za-z0-9_=,. -]{0,256}$`)

// Linux credentials are uint32. Reject overflow and the reserved -1 sentinel
// before any conversion, including calls that construct a Workload directly.
func validWorkloadID(id int) bool { return id > 0 && uint64(id) < 1<<32-1 }
