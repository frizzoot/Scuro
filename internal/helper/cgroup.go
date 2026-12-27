package helper

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"scuro/internal/helperipc"
)

// cgroup is one VM's cgroup v2 directory under the helper's delegated
// subtree (systemd unit with Delegate=yes).
type cgroup struct{ dir string }

// overheadMiB is QEMU's own memory on top of guest RAM.
const overheadMiB = 256

func newCgroup(parent, name string, vcpus, memMiB, maxPIDs int) (*cgroup, error) {
	dir := filepath.Join(parent, "vm-"+name)
	if err := os.Mkdir(dir, 0o755); err != nil {
		return nil, err
	}
	cg := &cgroup{dir: dir}
	if maxPIDs == 0 {
		maxPIDs = 512 // QEMU threads: vCPUs, I/O, VFIO; not guest processes
	}
	limits := [][2]string{
		{"memory.max", strconv.Itoa((memMiB + overheadMiB) << 20)},
		{"memory.swap.max", "0"},
		{"cpu.max", fmt.Sprintf("%d 100000", vcpus*100000)},
		{"pids.max", strconv.Itoa(maxPIDs)},
	}
	for _, l := range limits {
		if err := os.WriteFile(filepath.Join(dir, l[0]), []byte(l[1]), 0); err != nil {
			cg.remove()
			return nil, fmt.Errorf("cgroup %s: %w", l[0], err)
		}
	}
	return cg, nil
}

func (c *cgroup) open() (*os.File, error) { return os.Open(c.dir) }

// kill stops every process in the cgroup at once.
func (c *cgroup) kill() error {
	return os.WriteFile(filepath.Join(c.dir, "cgroup.kill"), []byte("1"), 0)
}

func (c *cgroup) remove() error { return os.Remove(c.dir) }

func (c *cgroup) cleanup() error {
	c.kill()
	err := ignoreMissing(c.remove())
	for attempt := 0; err != nil && attempt < 50; attempt++ {
		time.Sleep(20 * time.Millisecond)
		err = ignoreMissing(c.remove())
	}
	return err
}

// ownCgroup returns the helper's cgroup v2 directory from /proc/self/cgroup.
func ownCgroup(fsRoot string) (string, error) {
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if p, ok := strings.CutPrefix(line, "0::"); ok {
			return filepath.Join(fsRoot, p), nil
		}
	}
	return "", fmt.Errorf("no cgroup v2 entry in /proc/self/cgroup")
}

// setupDelegation moves the helper into <own>/helper so <own> can hold VM
// cgroups (cgroup v2 forbids processes in non-leaf groups), enables the
// controllers it needs, and returns the parent for VM cgroups.
func setupDelegation(fsRoot string) (string, error) {
	own, err := ownCgroup(fsRoot)
	if err != nil {
		return "", err
	}
	have, err := os.ReadFile(filepath.Join(own, "cgroup.controllers"))
	if err != nil {
		return "", err
	}
	// The kernel names no controller when it refuses one below.
	if missing := helperipc.MissingControllers(string(have)); len(missing) > 0 {
		return "", fmt.Errorf("this host does not have the cgroup controllers that limit VMs: %s. See: scuro doctor", strings.Join(missing, " "))
	}
	leaf := filepath.Join(own, "helper")
	if err := os.Mkdir(leaf, 0o755); err != nil && !os.IsExist(err) {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(leaf, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0); err != nil {
		return "", fmt.Errorf("moving helper into %s: %w (is Delegate=yes set?)", leaf, err)
	}
	if err := os.WriteFile(filepath.Join(own, "cgroup.subtree_control"), []byte("+"+strings.Join(helperipc.Controllers, " +")), 0); err != nil {
		return "", fmt.Errorf("enabling controllers: %w", err)
	}
	return own, nil
}
