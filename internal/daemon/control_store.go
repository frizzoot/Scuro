package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/strictjson"
)

const controlHost = -1

type controlHold struct {
	Network   bool `json:"network,omitempty"`
	VMs       bool `json:"vms,omitempty"`
	Releasing bool `json:"releasing,omitempty"`
}
type controlTarget struct {
	Name       string `json:"name"`
	Instance   string `json:"instance"`
	Owner      int    `json:"owner"`
	OwnerKnown bool   `json:"owner_known"`
	Resume     bool   `json:"resume"`
	Problem    string `json:"problem,omitempty"`
}

// controlBlock keeps the network of one boot of a VM blocked. It ends with the
// boot: another VM with the same name never takes it over.
type controlBlock struct {
	Name     string `json:"name"`
	Instance string `json:"instance"`
	Root     bool   `json:"root,omitempty"` // set by root: only root restores it
}
type controlState struct {
	Version int                      `json:"version"`
	Holds   map[int]controlHold      `json:"holds"`
	Targets map[string]controlTarget `json:"targets"`
	Blocks  map[string]controlBlock  `json:"blocks,omitempty"`
}

func emptyControlState() controlState {
	return controlState{Version: 1, Holds: map[int]controlHold{}, Targets: map[string]controlTarget{}, Blocks: map[string]controlBlock{}}
}
func (s controlState) copy() controlState {
	n := emptyControlState()
	for k, v := range s.Holds {
		n.Holds[k] = v
	}
	for k, v := range s.Targets {
		n.Targets[k] = v
	}
	for k, v := range s.Blocks {
		n.Blocks[k] = v
	}
	return n
}
func (s controlState) held(owner, except int) bool {
	for k, h := range s.Holds {
		if k != except && h.VMs && (k == controlHost || k == owner) {
			return true
		}
	}
	return false
}

// Controls stores owner-scoped restrictions separately from VM definitions.
// A damaged file keeps management available but fails closed for data and starts.
// Mutations are serialized by Daemon.controlMu; readers use this smaller lock.
type Controls struct {
	mu      sync.RWMutex
	dir     string
	state   controlState
	problem string
	damaged bool
}

// OpenControls opens private, durable control state under the daemon state dir.
// An empty directory disables changes; it never silently makes holds volatile.
func OpenControls(stateDir string) *Controls {
	c := &Controls{state: emptyControlState()}
	if stateDir == "" {
		return c
	}
	c.dir = filepath.Join(stateDir, "control")
	fail := func(err error) *Controls {
		c.problem = "The saved network block and VM pause are damaged: " + err.Error()
		if strictjson.IsNewer(err) {
			c.problem = "Cannot read the saved network block and VM pause: " + err.Error() + ". Update Scuro"
		}
		c.damaged = true
		return c
	}
	if err := os.MkdirAll(c.dir, 0700); err != nil {
		return fail(err)
	}
	fi, err := os.Lstat(c.dir)
	if err != nil {
		return fail(err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || !ok || int(st.Uid) != os.Geteuid() || fi.Mode().Perm()&0077 != 0 {
		return fail(errors.New("control directory must be owned by the daemon and private (0700)"))
	}
	f, err := os.OpenFile(filepath.Join(c.dir, "state.json"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if os.IsNotExist(err) {
		return c
	}
	if err != nil {
		return fail(err)
	}
	defer f.Close()
	fi, err = f.Stat()
	if err != nil {
		return fail(err)
	}
	st, ok = fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || !ok || int(st.Uid) != os.Geteuid() || fi.Mode().Perm()&0077 != 0 {
		return fail(errors.New("control state must be a private regular file owned by the daemon"))
	}
	data, err := io.ReadAll(io.LimitReader(f, helperipc.MaxFrame+1))
	if err != nil {
		return fail(err)
	}
	if len(data) > helperipc.MaxFrame {
		return fail(errors.New("control state is too large"))
	}
	var s controlState
	if err = strictjson.StoredVersion(data, &s, "version", 1); err != nil {
		return fail(err)
	}
	if err = s.check(); err != nil {
		return fail(err)
	}
	c.state = s
	return c
}
func (s controlState) check() error {
	if s.Version != 1 || s.Holds == nil || s.Targets == nil || len(s.Holds) > 1024 || len(s.Targets) > 4096 || len(s.Blocks) > 4096 {
		return errors.New("unsupported or oversized control state")
	}
	for k, h := range s.Holds {
		if k < controlHost || (h.Releasing && !h.VMs) {
			return errors.New("invalid control scope")
		}
	}
	for id, t := range s.Targets {
		if id == "" || len(id) > 64 || id != t.Instance || !policy.ValidName(t.Name) || t.Owner < 0 || len(t.Problem) > 4096 {
			return errors.New("invalid control VM record")
		}
	}
	for id, b := range s.Blocks {
		if id == "" || len(id) > 64 || id != b.Instance || !policy.ValidName(b.Name) {
			return errors.New("invalid network block record")
		}
	}
	return nil
}
func (c *Controls) snapshot() (controlState, string) {
	if c == nil {
		return emptyControlState(), ""
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.state.copy(), c.problem
}

// TrafficBlocked is shared by every router data entrypoint. Management does not
// use it. VM holds include a traffic hold, including incomplete releases.
func (c *Controls) TrafficBlocked(owner int) bool {
	if c == nil {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	h, g := c.state.Holds[owner], c.state.Holds[controlHost]
	return c.problem != "" || h.Network || h.VMs || g.Network || g.VMs
}

// VMBlocked says that the network of this one boot is blocked. Commands, copies
// and logins from this host go on; see router.VMBlocked.
func (c *Controls) VMBlocked(instance string) bool {
	if c == nil || instance == "" {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, ok := c.state.Blocks[instance]
	return ok
}

// blockOf says whether the network of this one boot is blocked, and whether
// only root can restore it.
func (c *Controls) blockOf(instance string) (blocked, byRoot bool) {
	if c == nil {
		return false, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	b, blocked := c.state.Blocks[instance]
	return blocked, b.Root
}

// networkBlocks are the blocks on the network of a VM, for VMInfo.
func (c *Controls) networkBlocks(owner int, instance string) (out []string) {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	h, g := c.state.Holds[owner], c.state.Holds[controlHost]
	if c.problem != "" || g.Network || g.VMs {
		out = append(out, helperipc.NetworkBlockHost)
	}
	if h.Network || h.VMs {
		out = append(out, helperipc.NetworkBlockUser)
	}
	if _, one := c.state.Blocks[instance]; one {
		out = append(out, helperipc.NetworkBlockVM)
	}
	return out
}
func (c *Controls) executionHeld(owner int) bool {
	if c == nil {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.problem != "" || c.state.Holds[owner].VMs || c.state.Holds[controlHost].VMs
}
func (c *Controls) changeable() error {
	if c == nil || c.dir == "" {
		return errors.New("a network block or VM pause must stay active after a restart of the daemon, so the daemon needs a state directory (-state-dir)")
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.damaged {
		return errors.New(c.problem)
	}
	return nil
}

// save publishes restrictive intent even if writing fails. A release only
// publishes after the new state is durably saved. Callers surface every error.
func (c *Controls) save(s controlState, restrictive bool) error {
	s = s.copy() // the caller keeps changing its own maps
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, h := range s.Holds {
		if !h.Network && !h.VMs {
			delete(s.Holds, k)
		}
	}
	if err := s.check(); err != nil {
		return err
	}
	if restrictive {
		c.state = s
	}
	data, err := json.Marshal(s)
	if err == nil && len(data) > helperipc.MaxFrame {
		err = errors.New("control state is too large")
	}
	if err == nil {
		err = writeControlState(c.dir, data)
	}
	if err != nil {
		c.problem = "Cannot save the network block and VM pause. They stay active: " + err.Error()
		return errors.New(c.problem)
	}
	c.state = s
	c.problem = ""
	return nil
}
func writeControlState(dir string, data []byte) error {
	f, err := os.CreateTemp(dir, ".state-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), filepath.Join(dir, "state.json")); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err = d.Sync(); err != nil {
		return fmt.Errorf("sync control directory: %w", err)
	}
	return nil
}
