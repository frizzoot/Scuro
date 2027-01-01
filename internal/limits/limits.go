// Package limits reads and writes the host's limits: how many vCPUs and how
// much guest memory all running and paused VMs may have together. The helper
// enforces them when a VM starts.
//
// They count what the policies give to the guests. QEMU's own memory comes on
// top, so they are no protection against a host that runs out of memory.
package limits

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"scuro/internal/fit"
	"scuro/internal/strictjson"
	"scuro/internal/trust"
)

// Path is the file of the installed host. Only root writes it.
const Path = "/etc/scuro/limits.json"

// The largest values, far above any host, so that a sum never overflows.
const (
	MaxVCPUs     = 1 << 20
	MaxMemoryMiB = 1 << 30
)

const maxFile = 4 << 10

// Limits are the largest sums over all running and paused VMs. 0: no limit.
type Limits struct {
	VCPUs     int `json:"vcpus"`
	MemoryMiB int `json:"memory_mib"`
}

// Check refuses values that cannot be a limit.
func (l Limits) Check() error {
	if l.VCPUs < 0 || l.VCPUs > MaxVCPUs {
		return fmt.Errorf("vcpus: %d is outside 0-%d", l.VCPUs, MaxVCPUs)
	}
	if l.MemoryMiB < 0 || l.MemoryMiB > MaxMemoryMiB {
		return fmt.Errorf("memory_mib: %d is outside 0-%d", l.MemoryMiB, MaxMemoryMiB)
	}
	return nil
}

// JSON returns the contents of the file.
func (l Limits) JSON() []byte {
	b, _ := json.MarshalIndent(l, "", "  ")
	return append(b, '\n')
}

// Load reads the limits. A host without the file has none. With rootOwned,
// only root may own or be able to change the file and what leads to it. Every
// other fault is an error, so that a damaged file never means "no limit".
func Load(path string, rootOwned bool) (Limits, error) {
	var l Limits
	if rootOwned {
		if err := trust.CheckDir(filepath.Dir(path), 0); err != nil {
			return l, err
		}
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return l, nil
	}
	if rootOwned {
		if err := trust.CheckFile(path, 0); err != nil {
			return l, err
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return l, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return l, err
	}
	if len(data) > maxFile {
		return l, fmt.Errorf("%s: larger than %d bytes", path, maxFile)
	}
	if l, err = parse(data); err != nil {
		return Limits{}, fmt.Errorf("%s: %w", path, err)
	}
	if err := l.Check(); err != nil {
		return Limits{}, fmt.Errorf("%s: %w", path, err)
	}
	return l, nil
}

// parse reads the object that JSON writes: each of the two names once, with a
// whole number. encoding/json alone would read null, a repeated name and a
// missing one as 0, which means no limit.
func parse(data []byte) (Limits, error) {
	var l Limits
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if t, err := dec.Token(); err != nil {
		return l, err
	} else if t != json.Delim('{') {
		return l, errors.New("not a JSON object")
	}
	missing := map[string]*int{"vcpus": &l.VCPUs, "memory_mib": &l.MemoryMiB}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return l, err
		}
		name, _ := t.(string)
		to := missing[name]
		if to == nil && name != "vcpus" && name != "memory_mib" {
			return l, &strictjson.NewerError{What: fmt.Sprintf("the unknown field %q", name)}
		}
		if to == nil {
			return l, fmt.Errorf("repeated name %q", name)
		}
		delete(missing, name)
		if t, err = dec.Token(); err != nil {
			return l, err
		}
		number, ok := t.(json.Number)
		if *to, err = strconv.Atoi(number.String()); !ok || err != nil {
			return l, fmt.Errorf("%s is not a whole number", name)
		}
	}
	if _, err := dec.Token(); err != nil { // the closing brace
		return l, err
	}
	if len(missing) > 0 {
		return l, errors.New("vcpus and memory_mib must both be given")
	}
	if _, err := dec.Token(); err != io.EOF {
		return l, strictjson.ErrTrailing
	}
	return l, nil
}

// Problems says what stops a VM with the resources need from starting beside
// VMs that already have used. It is empty when the limits allow it.
func (l Limits) Problems(name string, used, need Limits) []string {
	var out []string
	if l.VCPUs > 0 && used.VCPUs+need.VCPUs > l.VCPUs {
		out = append(out, fmt.Sprintf("VM %s needs %s, and this host allows %d for all VMs together. Running and paused VMs have %d",
			name, vcpus(need.VCPUs), l.VCPUs, used.VCPUs))
	}
	if l.MemoryMiB > 0 && used.MemoryMiB+need.MemoryMiB > l.MemoryMiB {
		out = append(out, fmt.Sprintf("VM %s needs %s of guest memory, and this host allows %s for all VMs together. Running and paused VMs have %s",
			name, Memory(need.MemoryMiB), Memory(l.MemoryMiB), Memory(used.MemoryMiB)))
	}
	return out
}

func vcpus(n int) string {
	if n == 1 {
		return "1 vCPU"
	}
	return fmt.Sprintf("%d vCPUs", n)
}

// Memory renders a number of MiB, such as 2.0 GiB.
func Memory(mib int) string { return fit.Bytes(uint64(mib) << 20) }
