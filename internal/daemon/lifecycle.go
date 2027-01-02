package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"os/user"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"scuro/internal/chansec"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/proto"
	"scuro/internal/router"
)

// stopPoll is how often a clean stop checks whether the VM has exited.
var stopPoll = 250 * time.Millisecond

// saved returns the saved-VM store, an in-memory one if none was set.
func (d *Daemon) saved() *Saved {
	d.savedOnce.Do(func() {
		if d.Saved == nil {
			d.Saved, _ = OpenSaved("", d.Log)
		}
	})
	return d.Saved
}

// helperVM asks the helper whether name is running, and returns what it
// reports.
func (d *Daemon) helperVM(name string) (helperipc.VMInfo, bool, error) {
	resp, err := d.Helper.Do(helperipc.Request{Op: helperipc.OpList})
	if err != nil {
		return helperipc.VMInfo{}, false, err
	}
	if resp.Error != "" {
		return helperipc.VMInfo{}, false, errors.New(resp.Error)
	}
	for _, v := range resp.VMs {
		if v.Name == name {
			return v, true, nil
		}
	}
	return helperipc.VMInfo{}, false, nil
}

// stopTimeout turns the request's timeout into a duration.
func stopTimeout(sec int) (time.Duration, error) {
	switch {
	case sec == 0:
		sec = helperipc.DefaultStopTimeout
	case sec < 1 || sec > helperipc.MaxStopTimeout:
		return 0, fmt.Errorf("the stop timeout must be 1-%d seconds", helperipc.MaxStopTimeout)
	}
	return time.Duration(sec) * time.Second, nil
}

// stopVM stops a running VM. Unless force is set it first asks the VM's agent
// for a clean stop (the workload gets SIGTERM, GPU memory is wiped in the
// guest, the VM powers itself off) and waits up to timeout; if the agent
// cannot be asked, or the VM is still running after that, it is turned off at
// once, as a forced stop always is. It returns a note for the user when the
// stop was not clean. The caller must not hold d.mu.
func (d *Daemon) stopVM(uid int, name string, force bool, timeout time.Duration) (string, error) {
	return d.stopVMInstance(uid, name, force, timeout, "")
}

// stopVMInstance is stopVM for the instance expected only, when expected is
// set. The forced stop asks the helper for the same instance.
func (d *Daemon) stopVMInstance(uid int, name string, force bool, timeout time.Duration, expected string) (string, error) {
	d.mu.Lock()
	if err := d.canManage(uid, name); err != nil {
		d.mu.Unlock()
		return "", err
	}
	if !force {
		if err := d.executionAllowedName(name); err != nil {
			d.mu.Unlock()
			return "", fmt.Errorf("%w. A clean shutdown needs a running VM. Resume it first, or power it off with scuro stop -force", err)
		}
	}
	info, running, err := d.helperVM(name)
	if err != nil {
		d.mu.Unlock()
		return "", err
	}
	if running && !d.NoOwners && uid != 0 && info.Instance != "" &&
		(info.OwnerUID == nil || *info.OwnerUID != uid) {
		d.mu.Unlock()
		return "", fmt.Errorf("%s is a live VM whose owner does not match this user", name)
	}
	if expected != "" && (!running || info.Instance != expected) {
		d.mu.Unlock()
		return "", fmt.Errorf("%s is a different VM instance", name)
	}
	finishStop := d.beginHostStop(name)
	d.mu.Unlock()
	defer finishStop()
	if !running {
		if _, ok := d.saved().Get(name); ok {
			return "", fmt.Errorf("%s is already stopped", name)
		}
		return "", fmt.Errorf("%s is not running", name)
	}
	var note string
	clean := false
	if !force {
		why := d.cleanStop(name, info, timeout)
		if err := d.executionAllowedName(name); err != nil {
			return "", err
		}
		if why == "" {
			clean = true
		} else {
			note = why + ". Turned it off instead"
			d.Log.Warn("clean stop failed; forcing the VM off", "name", name, "why", why)
		}
	}
	if !clean {
		d.mu.Lock()
		if !force {
			if err := d.executionAllowedName(name); err != nil {
				d.mu.Unlock()
				return "", err
			}
		}
		// Unregister first: the router must stop serving a VM before its CID
		// can be handed to another one.
		old, routed := d.VMs.ByName(name)
		d.VMs.Remove(name)
		resp, stopErr := d.Helper.Do(helperipc.Request{Op: helperipc.OpStop, Name: name, ExpectedInstance: info.Instance})
		if stopErr == nil && resp.Error != "" && !strings.Contains(resp.Error, "is not running") {
			stopErr = errors.New(resp.Error)
		}
		if stopErr != nil {
			current, live, probeErr := d.helperVM(name)
			// Keep routing closed unless the helper still recognizes the same
			// process, owner and instance. No new enrollment is needed.
			if probeErr == nil && live && routed && old.Instance == info.Instance && old.CID == info.CID && sameRuntimeVM(info, current) {
				// Starts with this name are excluded until finishStop.
				d.VMs.Add(old)
				d.mu.Unlock()
				return "", fmt.Errorf("stop failed. Routing restored for %s: %w", name, stopErr)
			}
			d.mu.Unlock()
			return "", fmt.Errorf("stop failed. Check it with scuro ps. If it is still running, run scuro stop -force %s: %w", name, stopErr)
		}
		d.mu.Unlock()
		if len(info.GPUs) > 0 {
			if note != "" {
				note += "\n"
			}
			note += "the GPU memory was not wiped inside the VM, so it is wiped before the card's next use"
		}
	}
	d.mu.Lock()
	d.VMs.Remove(name)
	d.dropForgotten(name)
	d.mu.Unlock()
	d.Log.Info("vm stopped", "name", name, "clean", clean, "by_uid", uid)
	return note, nil
}

// beginHostStop records an authorized stop before it can race a guest's
// poweroff. The caller holds mu here and releases it before running the
// returned cleanup.
func (d *Daemon) beginHostStop(name string) func() {
	delete(d.guestReboots, name)
	if d.hostStops == nil {
		d.hostStops = make(map[string]int)
	}
	d.hostStops[name]++
	return func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.hostStops[name]--
		if d.hostStops[name] == 0 {
			delete(d.hostStops, name)
		}
	}
}

// cleanStop asks the agent to stop and waits for the VM to exit. It returns
// "" on success, or why not.
func (d *Daemon) cleanStop(name string, info helperipc.VMInfo, timeout time.Duration) string {
	if info.NoAgent {
		return d.powerdownStop(name, info, timeout)
	}
	if d.Shutdown == nil {
		return "clean stop is unavailable"
	}
	if _, ok := d.VMs.ByName(name); !ok {
		return name + " was started by an earlier daemon run, so its agent cannot be reached"
	}
	// A paused agent cannot answer.
	if info.State == helperipc.StatePaused {
		d.mu.Lock()
		if err := d.executionAllowedName(name); err != nil {
			d.mu.Unlock()
			return err.Error()
		}
		resp, err := d.Helper.Do(helperipc.Request{Op: helperipc.OpResume, Name: name, ExpectedInstance: info.Instance})
		d.mu.Unlock()
		if err == nil && resp.Error != "" {
			err = errors.New(resp.Error)
		}
		if err != nil {
			return "could not resume the paused VM for a clean stop: " + err.Error()
		}
	}
	d.mu.Lock()
	unlock := sync.OnceFunc(d.mu.Unlock)
	defer unlock()
	var shutdownErr error
	current, live, lookupErr := d.helperVM(name)
	switch {
	case lookupErr != nil:
		shutdownErr = lookupErr
	case !live:
		return ""
	case info.Instance != "" && !sameRuntimeVM(info, current):
		shutdownErr = errors.New("the VM changed while requesting shutdown")
	case d.ShutdownInstance != nil && info.Instance != "":
		unlock() // the router asks this boot only, and the guest may not answer
		shutdownErr = d.ShutdownInstance(name, info.Instance)
	default:
		shutdownErr = d.Shutdown(name)
	}
	unlock()
	if shutdownErr != nil {
		return "could not ask the VM to stop: " + shutdownErr.Error()
	}
	if !d.waitHelperStop(name, timeout) {
		return fmt.Sprintf("%s did not power off within %s", name, timeout)
	}
	return ""
}

// waitHelperStop polls the helper until name is no longer running or timeout
// expires, starting fast and backing off up to stopPoll.
func (d *Daemon) waitHelperStop(name string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	delay := min(25*time.Millisecond, stopPoll)
	if delay <= 0 {
		delay = stopPoll
	}
	for {
		_, running, err := d.helperVM(name)
		if err == nil && !running {
			return true
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return false
		}
		time.Sleep(min(delay, rem))
		delay = min(delay*2, stopPoll)
	}
}

// powerdownStop is the clean stop of a guest without the Scuro agent: it
// presses the ACPI power button and waits for the VM to exit. It returns "" on
// success, or why not (a guest that ignores the button is then turned off).
func (d *Daemon) powerdownStop(name string, info helperipc.VMInfo, timeout time.Duration) string {
	if info.State == helperipc.StatePaused {
		d.mu.Lock()
		if err := d.executionAllowedName(name); err != nil {
			d.mu.Unlock()
			return err.Error()
		}
		resp, err := d.Helper.Do(helperipc.Request{Op: helperipc.OpResume, Name: name, ExpectedInstance: info.Instance})
		d.mu.Unlock()
		if err == nil && resp.Error != "" {
			err = errors.New(resp.Error)
		}
		if err != nil {
			return "could not resume the paused VM for a clean stop: " + err.Error()
		}
	}
	resp, err := d.Helper.Do(helperipc.Request{Op: helperipc.OpPowerdown, Name: name, ExpectedInstance: info.Instance})
	if err == nil && resp.Error != "" {
		err = errors.New(resp.Error)
	}
	if err != nil {
		return "could not press the power button: " + err.Error()
	}
	if !d.waitHelperStop(name, timeout) {
		return fmt.Sprintf("%s did not power off within %s (it may ignore the power button)", name, timeout)
	}
	return ""
}

// dropForgotten forgets name if it was started with -rm. Call with d.mu held.
func (d *Daemon) dropForgotten(name string) {
	if v, ok := d.saved().Get(name); ok && v.Forget {
		if err := d.saved().Delete(name); err != nil {
			d.Log.Warn("could not remove the definition of a VM started with -forget-on-stop", "name", name, "err", err)
		}
	}
}

// startOptions are the parts of a start that most starts leave out.
type startOptions struct {
	boot           string // helperipc.Request.VaultUpgrade
	reattach       string
	manifest       string // the only image build to start
	keepMinRelease bool
}

// startLocked starts a VM from its policy and image, registers it with the
// router and saves it so it can be started again by name. Call with d.mu held.
func (d *Daemon) startLocked(uid, owner int, text, image string, forget bool, keys []string, o startOptions) helperipc.Response {
	resp := d.startVM(uid, owner, text, image, forget, keys, o)
	if resp.Error == "" {
		// The reply carries what `scuro ps` would show, so the command can
		// say which protections this start resolved.
		d.VMs.annotate(resp.VMs, d.NoInspect)
	}
	return resp
}

func (d *Daemon) startVM(uid, owner int, text, image string, forget bool, keys []string, o startOptions) helperipc.Response {
	if err := helperipc.HostChange(); err != nil {
		return helperipc.Response{Error: err.Error()}
	}
	if err := d.executionAllowed(owner); err != nil {
		return helperipc.Response{Error: err.Error()}
	}
	fail := func(err error) helperipc.Response { return helperipc.Response{Error: err.Error()} }
	// Parse here too: the router enforces this exact policy object.
	p, err := policy.Parse([]byte(text))
	if err != nil {
		return fail(err)
	}
	if d.hostStops[p.Name] != 0 {
		return fail(fmt.Errorf("%s has a stop in progress. Retry after it finishes", p.Name))
	}
	// A saved VM's name stays its owner's: nobody else may start a different
	// VM under it.
	sv, hasSaved := d.saved().Get(p.Name)
	if hasSaved && sv.Owner != uid && uid != 0 && !d.NoOwners {
		return fail(fmt.Errorf("%s is a saved VM of %s. Pick another name, or ask them to remove it (scuro rm %s)", p.Name, ownerName(sv.Owner), p.Name))
	}
	if err := d.checkSecrets(owner, p); err != nil {
		return fail(err)
	}
	// Keys come with a start from the CLI; a later boot uses the saved ones.
	if sv, ok := d.saved().Get(p.Name); ok && sv.Owner == owner && len(keys) == 0 {
		keys = sv.LoginKeys
	}
	keys, _ = proto.LoginKeys(keys)
	secure, err := d.secureFor(p)
	if err != nil {
		return fail(err)
	}
	hreq := helperipc.Request{Op: helperipc.OpStart, Policy: text, Image: image, Owner: owner, VaultUpgrade: o.boot, RequireNewVault: p.Resources.VaultMiB > 0 && !hasSaved && o.reattach != helperipc.ReattachVault, Reattach: o.reattach,
		ExpectedManifest: o.manifest, KeepMinRelease: o.keepMinRelease}
	if secure {
		hreq.TrustKey = chansec.EncodePin(d.ID.Public)
	}
	d.startActive.Add(1)
	d.startSeq.Add(1)
	defer func() {
		d.startSeq.Add(1)
		d.startActive.Add(-1)
	}()
	resp, err := d.Helper.Do(hreq)
	if err != nil {
		return fail(err)
	}
	if resp.Error != "" || len(resp.VMs) != 1 {
		return *resp
	}
	info := resp.VMs[0]
	if info.Name != p.Name {
		d.Helper.Do(helperipc.Request{Op: helperipc.OpStop, Name: info.Name})
		return fail(fmt.Errorf("daemon: helper started %q, expected %q", info.Name, p.Name))
	}
	e2e := info.EndToEnd == helperipc.EndToEndOn
	if !info.NoAgent && e2e != p.Network.EndToEndOn() {
		d.Helper.Do(helperipc.Request{Op: helperipc.OpStop, Name: info.Name})
		return fail(fmt.Errorf("daemon: helper set end-to-end encryption %v for %s, but its policy says %v. Is the helper older than the daemon?", e2e, p.Name, p.Network.EndToEndOn()))
	}
	v := &router.VM{Name: p.Name, Instance: info.Instance, CID: info.CID, Policy: p, Secure: secure && !info.NoAgent, Owner: owner, EndToEnd: e2e, NoAgent: info.NoAgent, HasTPM: info.TPM != "", Login: ownerLogin(owner, p.Name, keys)}
	v.PreviousBoot = info.PreviousBoot
	if d.RecoverRuntime {
		if info.Instance == "" || info.PID <= 0 || info.CID < 3 || info.Image != image || info.OwnerUID == nil || *info.OwnerUID != owner {
			return runtimeStartError(p.Name, errors.New("the helper did not confirm the running VM and its owner"))
		}
		d.bindRuntime(v, info, forget)
		if err := v.SaveRuntime(); err != nil {
			stopped, stopErr := d.Helper.Do(helperipc.Request{Op: helperipc.OpStop, Name: info.Name, ExpectedInstance: info.Instance})
			if stopErr == nil && stopped != nil && stopped.Error == "" {
				return fail(fmt.Errorf("%s was stopped because its runtime record could not be saved. Read the journal of scuro-helper, and try again: %w", p.Name, err))
			}
			return runtimeStartError(p.Name, err)
		}
	}
	d.VMs.Add(v)
	d.Log.Info("vm registered", "name", p.Name, "cid", info.CID, "secure_channel", secure, "end_to_end", e2e, "owner_uid", owner, "policy", p.Hash())
	saved := SavedVM{Name: p.Name, Image: image, Policy: text, Owner: owner, Forget: forget, KeepMinRelease: o.keepMinRelease, Instance: info.Instance, LoginKeys: keys}
	if o.boot == helperipc.VaultBootPrevious {
		// Recovery is one boot. Keep the approved policy for the next normal start.
		if current, ok := d.saved().Get(p.Name); ok {
			saved.Policy = current.Policy
		}
	}
	if err := d.saved().Put(saved); err != nil {
		d.Log.Warn("could not save the VM; it runs, but cannot be started again by name", "name", p.Name, "err", err)
		resp.Log += "warning: " + p.Name + " runs, but could not be saved to start again by name: " + err.Error() + "\n"
	} else if sv, ok := d.saved().Get(p.Name); ok {
		for i := range resp.VMs {
			if resp.VMs[i].Name == p.Name {
				resp.VMs[i].Definition = sv.Definition
			}
		}
	}
	return *resp
}

// ownerLogin is the account a machine whose root is its vault makes for its
// owner: the owner's host login name, a uid, the VM's name as host name and
// the keys. nil when the owner has no name a machine can use; the machine
// then has no account but root, reached with scuro exec.
func ownerLogin(owner int, name string, keys []string) *proto.Login {
	u, err := user.LookupId(strconv.Itoa(owner))
	if err != nil {
		return nil
	}
	l := &proto.Login{Name: u.Username, UID: proto.LoginUID(owner), Hostname: name, Keys: keys}
	if l.Validate() != nil {
		return nil
	}
	return l
}

// startsAgain refuses a second start of the VM of an image build. Each way to
// start a saved VM asks it.
func (sv SavedVM) startsAgain() error {
	if sv.KeepMinRelease {
		return fmt.Errorf("%s belongs to an image build and can start only once", sv.Name)
	}
	return nil
}

// boot starts the saved VM called name.
func (d *Daemon) boot(uid int, req helperipc.Request) helperipc.Response {
	fail := func(err error) helperipc.Response { return helperipc.Response{Error: err.Error()} }
	name := req.Name
	d.mu.Lock()
	defer d.mu.Unlock()
	sv, ok := d.saved().Get(name)
	if !ok {
		return fail(d.notSaved(uid, name, ""))
	}
	if err := d.canManageSaved(uid, sv); err != nil {
		return fail(err)
	}
	if err := d.canManage(uid, name); err != nil {
		return fail(err)
	}
	if req.ExpectedInstance != "" && sv.Instance != req.ExpectedInstance {
		return fail(fmt.Errorf("%s has a different saved VM instance", name))
	}
	if req.ExpectedDefinition != "" && sv.Definition != req.ExpectedDefinition {
		return fail(fmt.Errorf("the saved VM %s was replaced by another definition. Nothing was started", name))
	}
	if err := sv.startsAgain(); err != nil {
		return fail(err)
	}
	switch req.VaultUpgrade {
	case "":
		if req.Policy != "" {
			return fail(errors.New("start only takes a policy with -recover"))
		}
	case helperipc.VaultBootPrevious:
		v, err := d.showUpgradeVault(sv)
		if err != nil {
			return fail(err)
		}
		if req.Policy != "" {
			vp, err := policy.Parse([]byte(req.Policy))
			if err != nil {
				return fail(err)
			}
			if vp.Name != name {
				return fail(fmt.Errorf("the recovery policy is for %s, expected %s", vp.Name, name))
			}
			sv.Policy = req.Policy
		} else if old, ok, err := d.saved().previousPolicy(sv, v.Boot); err != nil {
			return fail(fmt.Errorf("cannot read the previous policy of %s: %w", name, err))
		} else if ok {
			sv.Policy = old.Policy
		}
	default:
		return fail(errors.New("start: unknown vault boot selection"))
	}
	return d.startLocked(uid, sv.Owner, sv.Policy, sv.Image, sv.Forget, nil, startOptions{boot: req.VaultUpgrade})
}

// restart stops a running VM and starts it again from its saved policy and
// image: a fresh boot, with new scratch and channel keys.
func (d *Daemon) restart(uid int, req helperipc.Request) helperipc.Response {
	if err := d.canManage(uid, req.Name); err != nil {
		return helperipc.Response{Error: err.Error()}
	}
	if err := d.executionAllowedName(req.Name); err != nil {
		return helperipc.Response{Error: err.Error()}
	}
	fail := func(err error) helperipc.Response { return helperipc.Response{Error: err.Error()} }
	sv, ok := d.saved().Get(req.Name)
	if !ok {
		return fail(d.notSaved(uid, req.Name, ", so it cannot be started again"))
	}
	if err := d.canManageSaved(uid, sv); err != nil {
		return fail(err)
	}
	if err := sv.startsAgain(); err != nil {
		return fail(fmt.Errorf("%w. To end the build, use scuro stop %s", err, req.Name))
	}
	timeout, err := stopTimeout(req.Timeout)
	if err != nil {
		return fail(err)
	}
	// An expected instance binds the restart to the boot the caller saw:
	// another boot under the name is never stopped.
	note, err := d.stopVMInstance(uid, req.Name, req.Force, timeout, req.ExpectedInstance)
	if err != nil && (req.ExpectedInstance != "" || !strings.HasSuffix(err.Error(), "is already stopped")) {
		return fail(err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	// Start the definition as it is now, not the copy read before the stop:
	// a change saved since then is kept. A definition that was removed or
	// replaced under the name is never started in its place.
	cur, ok := d.saved().Get(req.Name)
	switch {
	case ok && (cur.Definition != sv.Definition || cur.Owner != sv.Owner):
		return fail(fmt.Errorf("%s was stopped, but another definition now uses that hostname. Scuro did not start it. Run scuro ps -a and confirm the replacement before starting it", req.Name))
	case ok:
		sv = cur
	case !sv.Forget:
		return fail(fmt.Errorf("%s was stopped, but its saved definition was removed at the same time. Nothing was started", req.Name))
	}
	// A -forget-on-stop VM's entry goes when it stops, so its copy from
	// before the stop is the definition. Changes to it waited for the stop.
	resp := d.startLocked(uid, sv.Owner, sv.Policy, sv.Image, sv.Forget, nil, startOptions{})
	if note != "" {
		resp.Log = note + "\n" + resp.Log
	}
	return resp
}

// nameFree reports an error if name is taken by a saved or running VM, a
// saved definition that cannot be read, or kept storage.
func (d *Daemon) nameFree(uid int, name string) error {
	if !policy.ValidName(name) || name == policy.PeerHost {
		return fmt.Errorf("%q is not a valid hostname: 1-63 characters of a-z, 0-9 and '-', starting with a letter, and not host", name)
	}
	running, err := d.runningNames()
	if err != nil {
		return err
	}
	taken, err := d.nameTaken(uid, name, running)
	if err != nil {
		return err
	}
	if taken != "" {
		return errors.New(taken)
	}
	return nil
}

// runningNames is the set of VMs the helper runs.
func (d *Daemon) runningNames() (map[string]bool, error) {
	resp, err := d.Helper.Do(helperipc.Request{Op: helperipc.OpList})
	if err != nil {
		return nil, err
	}
	if resp.Error != "" {
		return nil, errors.New(resp.Error)
	}
	up := map[string]bool{}
	for _, v := range resp.VMs {
		up[v.Name] = true
	}
	return up, nil
}

// nameTaken tells uid why name is in use, or "" when it is free. An error means
// the inventory could not be read: the name is neither free nor taken.
func (d *Daemon) nameTaken(uid int, name string, running map[string]bool) (string, error) {
	if _, ok := d.saved().Get(name); ok {
		return alreadySaved(name), nil
	}
	if u, ok := d.saved().Unreadable(name); ok && d.mayRead(uid, u) {
		return u.message(name), nil
	} else if ok {
		return alreadySaved(name), nil
	}
	if running[name] {
		return fmt.Sprintf("a VM with the hostname %s is running", name), nil
	}
	if err := d.storageNameFree(name); err != nil {
		if errors.Is(err, errStorageKept) {
			return fmt.Sprintf("a vault or imported disk of an earlier VM uses the hostname %s", name), nil
		}
		return "", err
	}
	return "", nil
}

// maxHostnameTries bounds the search for a free hostname.
const maxHostnameTries = 200

// suggestHostname answers OpHostname: the first free hostname for a label.
// It reserves nothing, and a name only some inventory could not vouch for
// ends the search with an error rather than being skipped.
func (d *Daemon) suggestHostname(uid int, req helperipc.Request) helperipc.Response {
	fail := func(err error) helperipc.Response { return helperipc.Response{Error: err.Error()} }
	if req.Name != "" || req.NewName != "" || req.Policy != "" || req.Image != "" {
		return fail(errors.New("a hostname suggestion takes only a label"))
	}
	if err := policy.CheckLabel(req.Label); err != nil {
		return fail(err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	running, err := d.runningNames()
	if err != nil {
		return fail(err)
	}
	for n := 1; n <= maxHostnameTries; n++ {
		name := policy.HostnameCandidate(req.Label, n)
		taken, err := d.nameTaken(uid, name, running)
		if err != nil {
			return fail(err)
		}
		if taken == "" {
			return helperipc.Response{Hostname: name}
		}
	}
	return fail(fmt.Errorf("no free hostname for this label after %d tries. Choose one with -hostname", maxHostnameTries))
}

// admitNewVM checks a start from a policy. Such a start is always a new VM:
// it never replaces a saved definition. Its hostname must be free, unless
// the request explicitly reuses the kept vault or imported disk of a removed
// definition: then that storage must exist and belong to the caller, and
// nothing else may use the hostname. The checks only read.
func (d *Daemon) admitNewVM(uid int, p *policy.Policy, req helperipc.Request) error {
	name := p.Name
	reuse := req.ReuseVault || req.ReuseDisk
	switch {
	case req.ReuseVault && req.ReuseDisk:
		return errors.New("reuse either a vault or an imported disk, not both")
	case reuse && req.Forget:
		return errors.New("kept storage is attached only to a VM that stays saved")
	case req.ReuseVault && p.Resources.VaultMiB == 0:
		return fmt.Errorf("the policy of %s has no vault, so it cannot attach a kept vault", name)
	}
	if req.Label != "" {
		if err := policy.CheckLabel(req.Label); err != nil {
			return err
		}
	}
	if _, ok := d.saved().Get(name); ok {
		return fmt.Errorf("%s already has a saved VM definition. Start it with scuro start @%s", name, name)
	}
	if !reuse {
		return d.nameFree(uid, name)
	}
	running, err := d.runningNames()
	if err != nil {
		return err
	}
	if running[name] {
		return fmt.Errorf("a VM with the hostname %s is running", name)
	}
	if u, bad := d.saved().Unreadable(name); bad && d.mayRead(uid, u) {
		return errors.New(u.message(name))
	} else if bad {
		return errors.New(alreadySaved(name))
	}
	vault, disk, err := d.keptStorage(uid, name)
	if err != nil {
		return err
	}
	if req.ReuseVault && !vault {
		return fmt.Errorf("no kept vault of this user has the hostname %s. Nothing was started", name)
	}
	if req.ReuseDisk && !disk {
		return fmt.Errorf("no kept imported disk of this user has the hostname %s. Nothing was started", name)
	}
	return nil
}

// labelStarted gives a VM that a start from a policy just saved its label,
// and says so in the reply. The VM runs either way, so a label that cannot be
// saved is a warning, not a failed start.
func (d *Daemon) labelStarted(resp *helperipc.Response, name, label string) {
	if _, err := d.saved().SetLabel(name, label); err != nil {
		d.Log.Warn("could not save the label of a started VM", "name", name, "err", err)
		resp.Log += "warning: " + name + " runs, but its label could not be saved: " + err.Error() + "\n"
		return
	}
	for i := range resp.VMs {
		if resp.VMs[i].Name == name {
			resp.VMs[i].Label = label
		}
	}
}

// reattachOf is the helper's Reattach for a start that reuses storage.
func reattachOf(req helperipc.Request) string {
	switch {
	case req.ReuseVault:
		return helperipc.ReattachVault
	case req.ReuseDisk:
		return helperipc.ReattachDisk
	}
	return ""
}

// keptStorage reports whether uid has a vault and an imported disk named
// name. The helper lists only the caller's own (root: everyone's).
func (d *Daemon) keptStorage(uid int, name string) (vault, disk bool, err error) {
	for _, op := range []string{helperipc.OpVaults, helperipc.OpDisks} {
		resp, err := d.Helper.Do(helperipc.Request{Op: op, Owner: uid})
		if err != nil {
			return false, false, err
		}
		if resp.Error != "" {
			return false, false, errors.New(helperipc.PlainError(resp.Error))
		}
		for _, v := range resp.Vaults {
			vault = vault || (v.Name == name && (uid == 0 || v.OwnerUID == uid))
		}
		for _, k := range resp.Disks {
			disk = disk || (k.Name == name && !k.Ephemeral && (uid == 0 || k.OwnerUID == uid))
		}
	}
	return vault, disk, nil
}

// errStorageKept is the helper's StorageKept answer, as an error to test for.
var errStorageKept = errors.New(helperipc.StorageKept)

func (d *Daemon) storageNameFree(name string) error {
	resp, err := d.Helper.Do(helperipc.Request{Op: helperipc.OpStorageNameCheck, Name: name})
	if err != nil {
		return err
	}
	if resp == nil {
		return errors.New("the helper did not check the storage name")
	}
	if resp.Error != "" {
		msg := helperipc.PlainError(resp.Error)
		if msg == helperipc.StorageKept {
			return errStorageKept
		}
		return errors.New(msg)
	}
	return nil
}

// cloneOf is the saved VM that a clone request makes, with the preview of it.
// It saves nothing. d.mu must be held.
func (d *Daemon) cloneOf(uid int, req helperipc.Request) (SavedVM, *helperipc.ClonePlan, error) {
	var none SavedVM
	src, ok := d.saved().Get(req.Name)
	if !ok {
		return none, nil, d.notSaved(uid, req.Name, "")
	}
	if err := d.canManageSaved(uid, src); err != nil {
		return none, nil, err
	}
	if err := d.canManage(uid, req.Name); err != nil {
		return none, nil, err
	}
	if req.ExpectedDefinition != "" && src.Definition != req.ExpectedDefinition {
		return none, nil, fmt.Errorf("the saved VM %s was replaced by another definition", req.Name)
	}
	label, err := newLabel(req.Label, req.NewName)
	if err != nil {
		return none, nil, err
	}
	if err := d.nameFree(uid, req.NewName); err != nil {
		return none, nil, err
	}
	text, err := renamePolicy(src.Policy, req.NewName)
	if err != nil {
		return none, nil, err
	}
	image := src.Image
	if req.Image != "" {
		image = req.Image
	}
	nv := SavedVM{Name: req.NewName, Label: label, Image: image, Policy: text, Owner: uid, LoginKeys: src.LoginKeys}
	plan := &helperipc.ClonePlan{Source: src.Name, SourceDefinition: src.Definition, Name: nv.Name, Label: nv.DisplayLabel(),
		Image: nv.Image, Policy: nv.Policy, LoginKeys: len(nv.LoginKeys),
		Base: baseHash(append([]string{"clone", src.Definition, strconv.Itoa(src.Owner), src.Policy, nv.Name, nv.Label, nv.Image, strconv.Itoa(uid)}, nv.LoginKeys...)...)}
	if v, ok := d.VMs.ByName(src.Name); ok && v.Owner == src.Owner {
		p, err := policy.Parse([]byte(src.Policy))
		plan.RulesDiffer = err != nil || v.Pol() == nil || !sameRules(p, v.Pol())
	}
	return nv, plan, nil
}

// clonePlan answers OpClonePlan: what a clone would save.
func (d *Daemon) clonePlan(uid int, req helperipc.Request) helperipc.Response {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, plan, err := d.cloneOf(uid, req)
	if err != nil {
		return helperipc.Response{Error: err.Error()}
	}
	return helperipc.Response{ClonePlan: plan}
}

// clone saves a copy of a saved VM under a new name, owned by the caller. It
// copies the policy, the image name and the public login keys, never memory or
// disks: the
// clone boots fresh from the signed image like any other VM.
func (d *Daemon) clone(uid int, req helperipc.Request) helperipc.Response {
	fail := func(err error) helperipc.Response { return helperipc.Response{Error: err.Error()} }
	d.mu.Lock()
	defer d.mu.Unlock()
	nv, plan, err := d.cloneOf(uid, req)
	if err != nil {
		return fail(err)
	}
	if req.ApplyBase != "" && req.ApplyBase != plan.Base {
		return fail(errStaleClone)
	}
	if err := d.saved().Put(nv); err != nil {
		return fail(err)
	}
	nv, _ = d.saved().Get(req.NewName)
	d.Log.Info("vm cloned", "from", req.Name, "name", req.NewName, "image", nv.Image, "by_uid", uid)
	return helperipc.Response{VMs: []helperipc.VMInfo{savedInfo(nv)}}
}

// errStaleClone refuses a clone whose preview showed something else.
var errStaleClone = errors.New("the VM or the settings of the copy changed after the preview, so nothing was saved. Review the new preview")

// newLabel is the label of a new VM: the one asked for, or none (the
// hostname shows) when the request has none.
func newLabel(label, hostname string) (string, error) {
	if label == "" || label == hostname {
		return "", nil
	}
	return label, policy.CheckLabel(label)
}

// savedInfo is the list row of a saved VM that is not running. Its host
// ports are those of its saved policy, so a client can tell before a start
// whether SSH will be reachable.
func savedInfo(sv SavedVM) helperipc.VMInfo {
	v := helperipc.VMInfo{Name: sv.Name, Label: sv.DisplayLabel(), Definition: sv.Definition, LastInstance: sv.Instance, Image: sv.Image, Owner: ownerName(sv.Owner), State: helperipc.StateStopped}
	if p, err := policy.Parse([]byte(sv.Policy)); err == nil {
		v.HostPorts = hostPorts(p)
	}
	return v
}

// create saves a new VM definition, owned by the caller, from a policy and
// an image, and starts nothing. The name must be free in the way a start with
// NewVM needs: no saved definition, no running VM and no kept vault or disk.
// The image is checked when the VM starts, like a clone's.
func (d *Daemon) create(uid int, req helperipc.Request) helperipc.Response {
	fail := func(err error) helperipc.Response { return helperipc.Response{Error: err.Error()} }
	if req.Name != "" || req.NewName != "" || req.Forget || req.ReuseVault {
		return fail(errors.New("create takes only a policy, an image, a label and login keys"))
	}
	if !helperipc.ValidImageName(req.Image) {
		return fail(errors.New("create needs a policy and an installed image name"))
	}
	p, err := policy.Parse([]byte(req.Policy))
	if err != nil {
		return fail(err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	label, err := newLabel(req.Label, p.Name)
	if err != nil {
		return fail(err)
	}
	if err := d.nameFree(uid, p.Name); err != nil {
		return fail(err)
	}
	// Secrets are checked at start, so a secret can be set after create.
	keys, _ := proto.LoginKeys(req.LoginKeys)
	nv := SavedVM{Name: p.Name, Label: label, Image: req.Image, Policy: req.Policy, Owner: uid, LoginKeys: keys}
	if err := d.saved().Put(nv); err != nil {
		return fail(err)
	}
	nv, _ = d.saved().Get(p.Name)
	d.Log.Info("vm created", "name", p.Name, "image", req.Image, "policy", p.Hash(), "by_uid", uid)
	return helperipc.Response{VMs: []helperipc.VMInfo{savedInfo(nv)}}
}

// setLabel changes only the label of a saved VM, running or not. The
// hostname, the policy, storage, routes and projects all stay as they are.
// The reply's one row carries the new label.
func (d *Daemon) setLabel(uid int, req helperipc.Request) helperipc.Response {
	fail := func(err error) helperipc.Response { return helperipc.Response{Error: err.Error()} }
	if req.NewName != "" || req.Policy != "" || req.Image != "" {
		return fail(errors.New("a label change takes only the VM and its new label"))
	}
	if err := policy.CheckLabel(req.Label); err != nil {
		return fail(err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	sv, ok := d.saved().Get(req.Name)
	if !ok {
		return fail(d.notSaved(uid, req.Name, ""))
	}
	if err := d.canManageSaved(uid, sv); err != nil {
		return fail(err)
	}
	if err := d.canManage(uid, req.Name); err != nil {
		return fail(err)
	}
	if req.ExpectedDefinition != "" && sv.Definition != req.ExpectedDefinition {
		return fail(fmt.Errorf("the saved VM %s was replaced by another definition. Nothing was changed", req.Name))
	}
	if _, err := d.saved().SetLabel(req.Name, req.Label); err != nil {
		return fail(err)
	}
	sv, _ = d.saved().Get(req.Name)
	d.Log.Info("vm label changed", "name", req.Name, "by_uid", uid)
	return helperipc.Response{VMs: []helperipc.VMInfo{{Name: sv.Name, Label: sv.DisplayLabel()}}}
}

// remove forgets a stopped saved VM.
func (d *Daemon) removeInstance(uid int, name, expected, definition string) helperipc.Response {
	fail := func(err error) helperipc.Response { return helperipc.Response{Error: err.Error()} }
	d.mu.Lock()
	defer d.mu.Unlock()
	sv, ok := d.saved().Get(name)
	if !ok {
		if u, bad := d.saved().Unreadable(name); bad && expected == "" && definition == "" {
			return d.removeUnreadable(uid, name, u)
		}
		return fail(fmt.Errorf("%s is not a saved VM", name))
	}
	if expected != "" && sv.Instance != expected {
		return fail(fmt.Errorf("%s is a different VM instance. No removal attempted", name))
	}
	if definition != "" && sv.Definition != definition {
		return fail(fmt.Errorf("the saved VM %s was replaced by another definition. Nothing was removed", name))
	}
	if err := d.canManageSaved(uid, sv); err != nil {
		return fail(err)
	}
	if err := d.canManage(uid, name); err != nil {
		return fail(err)
	}
	if _, running, err := d.helperVM(name); err != nil {
		return fail(err)
	} else if running {
		return fail(fmt.Errorf("%s is running. Stop it first (scuro stop %s)", name, name))
	}
	if err := d.saved().Delete(name); err != nil {
		return fail(err)
	}
	d.Log.Info("saved vm removed", "name", name, "by_uid", uid)
	return helperipc.Response{}
}

// removeUnreadable removes a saved definition that did not load, for its
// owner or root. Its vault or imported disk stays, like for any removal. A
// definition from a newer version of Scuro is good, so it stays too.
func (d *Daemon) removeUnreadable(uid int, name string, u unreadableVM) helperipc.Response {
	if !d.mayRead(uid, u) {
		return helperipc.Response{Error: fmt.Sprintf("only the owner of the saved VM %s or root may remove it", name)}
	}
	if u.newer {
		return helperipc.Response{Error: u.message(name) + ". Nothing was removed"}
	}
	if _, running, err := d.helperVM(name); err != nil {
		return helperipc.Response{Error: err.Error()}
	} else if running {
		return helperipc.Response{Error: fmt.Sprintf("%s is running. Stop it first (scuro stop %s)", name, name)}
	}
	if err := d.saved().Delete(name); err != nil {
		return helperipc.Response{Error: err.Error()}
	}
	d.Log.Info("unreadable saved vm removed", "name", name, "by_uid", uid)
	return helperipc.Response{}
}

// pause freezes or thaws a running VM. With an expected instance, the helper
// refuses when another boot has the name, as it sends the command.
func (d *Daemon) pause(uid int, req helperipc.Request) helperipc.Response {
	if err := d.canManage(uid, req.Name); err != nil {
		return helperipc.Response{Error: err.Error()}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.executionAllowedName(req.Name); err != nil {
		return helperipc.Response{Error: err.Error()}
	}
	fail := func(err error) helperipc.Response { return helperipc.Response{Error: err.Error()} }
	if err := d.canManage(uid, req.Name); err != nil {
		return fail(err)
	}
	resp, err := d.Helper.Do(helperipc.Request{Op: req.Op, Name: req.Name, ExpectedInstance: req.ExpectedInstance})
	if err != nil {
		return fail(err)
	}
	if resp.Error == "" {
		d.Log.Info("vm "+req.Op, "name", req.Name, "by_uid", uid)
	}
	return *resp
}

// addStopped appends the saved VMs that are not running to a VM list. A caller
// that may not manage one sees that it exists, and nothing else from its saved
// policy or about which definition and boot it is.
func (d *Daemon) addStopped(uid int, vms []helperipc.VMInfo) []helperipc.VMInfo {
	up := map[string]bool{}
	for _, v := range vms {
		up[v.Name] = true
	}
	for _, sv := range d.saved().List() {
		if !up[sv.Name] {
			v := savedInfo(sv)
			if uid != 0 && !d.NoOwners && sv.Owner != uid {
				v = helperipc.VMInfo{Name: v.Name, Label: v.Name, Image: v.Image, Owner: v.Owner, State: v.State}
			}
			vms = append(vms, v)
		}
	}
	return vms
}

// applySaved replaces the policy of a stopped saved VM. Anything may change:
// it takes effect at the next start, when root sets the VM up again.
// With dry set, it reports the change and saves nothing, after the same
// read-only checks as a real apply. A non-empty expected base refuses the
// change unless the saved definition is still the one the preview saw.
func (d *Daemon) applySaved(uid int, p *policy.Policy, text string, dry bool, expected string) (helperipc.ApplyResult, string, error) {
	sv, _ := d.saved().Get(p.Name)
	if err := d.canManageSaved(uid, sv); err != nil {
		return helperipc.ApplyResult{}, "", err
	}
	base := savedBase(sv)
	if err := checkBase(expected, base); err != nil {
		return helperipc.ApplyResult{}, "", err
	}
	if _, up, err := d.helperVM(p.Name); err != nil {
		return helperipc.ApplyResult{}, "", err
	} else if up {
		return helperipc.ApplyResult{}, "", errors.New("the VM is running, but the daemon does not know its policy since its restart. Stop the VM first")
	}
	if err := d.canManage(uid, p.Name); err != nil {
		return helperipc.ApplyResult{}, "", err
	}
	if sv.Policy == text {
		return helperipc.ApplyResult{Hash: p.Hash(), Base: base}, "no changes: the saved policy is the same\n", nil
	}
	var changes []string
	if old, err := policy.Parse([]byte(sv.Policy)); err != nil {
		changes = []string{"~ saved policy, which could not be read"}
	} else {
		changes = diffPolicy(old, p)
		if len(changes) == 0 {
			changes = []string{"~ policy text, with the same settings"}
		}
		// A preview makes the same vault checks, so it fails where the
		// apply would. Only the apply keeps the original vault policy.
		if old.Resources.VaultMiB > 0 && old.Resources.VaultSeal == "" {
			resp, err := d.Helper.Do(helperipc.Request{Op: helperipc.OpVaults, Owner: sv.Owner})
			if err != nil {
				return helperipc.ApplyResult{}, "", err
			}
			if resp == nil || resp.Error != "" {
				return helperipc.ApplyResult{}, "", errors.New("cannot read the vault of this VM, so the changed policy was not saved")
			}
			for _, v := range resp.Vaults {
				if v.Name != sv.Name || v.Boot == nil || v.Boot.Image != sv.Image {
					continue
				}
				_, kept, err := d.saved().previousPolicy(sv, v.Boot)
				if err == nil && !kept && !dry {
					err = d.saved().savePreviousPolicy(sv, v.Boot)
				}
				if err != nil {
					return helperipc.ApplyResult{}, "", fmt.Errorf("cannot save the original policy of the vault: %w", err)
				}
				break
			}
		}
	}
	if dry {
		return helperipc.ApplyResult{Changes: changes, Hash: p.Hash(), Base: base}, "", nil
	}
	sv.Policy, sv.Saved = text, 0
	if err := d.saved().Put(sv); err != nil {
		return helperipc.ApplyResult{}, "", err
	}
	d.Log.Info("saved policy replaced", "name", p.Name, "by_uid", uid, "policy", p.Hash())
	return helperipc.ApplyResult{Changes: changes, Hash: p.Hash()}, fmt.Sprintf("Saved the new policy for %s. It takes effect at the next start\n", p.Name), nil
}

// removeImage deletes the installed image name unless a VM uses it. Saved VMs
// count as users, running or not, because deleting their image would leave
// `scuro start` with nothing to boot. Forget entries (-forget-on-stop) are skipped:
// they vanish when their VM stops, and the helper already refuses an image a
// running VM uses.
// With expected, the helper deletes only the build with that manifest digest.
// removeImage is called with the daemon lock held across authorization and removal.
func (d *Daemon) removeImage(name, expected string) helperipc.Response {
	var users []string
	for _, sv := range d.saved().List() {
		if sv.Image == name && !sv.Forget {
			users = append(users, sv.Name)
		}
	}
	if len(users) > 0 {
		sort.Strings(users)
		return helperipc.Response{Error: fmt.Sprintf("the image %s is used by the saved VM %s. Remove the VM first (scuro rm NAME) or clone it onto another image", name, strings.Join(users, ", "))}
	}
	resp, err := d.Helper.Do(helperipc.Request{Op: helperipc.OpImageRemove, Name: name, ExpectedManifest: expected})
	if err != nil {
		return helperipc.Response{Error: err.Error()}
	}
	if resp.Error == "" {
		if err := d.imageOwners().forget(name); err != nil {
			resp.Error = fmt.Sprintf("%s was removed, but its owner record needs attention: %v", name, err)
		}
	}
	return *resp
}

type guestReboot struct {
	instance string
	// Policy of a running recovery boot, if one requested the reboot.
	recoveryPolicy string
}

// GuestRestart starts the saved VM name again after a reboot asked for
// inside it, the same as `scuro restart` by its owner: it waits for the VM to
// power off, then boots it fresh from its saved policy and image.
func (d *Daemon) GuestRestart(name string, owner int, instance string) error {
	if err := d.queueGuestRestart(name, owner, instance); err != nil {
		return err
	}
	go func() {
		defer func() {
			d.mu.Lock()
			if d.guestReboots[name].instance == instance {
				delete(d.guestReboots, name)
			}
			d.mu.Unlock()
		}()
		deadline := time.Now().Add(time.Duration(helperipc.DefaultStopTimeout) * time.Second)
		for {
			done, err := d.guestRestartStep(name, owner, instance)
			if err != nil {
				d.Log.Warn("a reboot inside the VM did not start it again; its storage and saved definition stay", "name", name, "instance", instance, "err", err)
				return
			}
			if done {
				d.Log.Info("VM restarted after a reboot inside it", "name", name, "previous_instance", instance)
				return
			}
			if time.Now().After(deadline) {
				d.Log.Warn("the VM did not power off for its reboot; it was not forced off", "name", name, "instance", instance)
				return
			}
			time.Sleep(stopPoll)
		}
	}()
	return nil
}

func (d *Daemon) queueGuestRestart(name string, owner int, instance string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	sv, ok := d.saved().Get(name)
	v, live := d.VMs.ByName(name)
	if instance == "" || !ok || sv.Owner != owner || sv.Instance != instance || !live || v.Instance != instance || v.Owner != owner {
		return fmt.Errorf("%s is not the VM that asked for the reboot", name)
	}
	if err := sv.startsAgain(); err != nil {
		return err
	}
	if d.hostStops[name] != 0 || d.guestReboots[name].instance == instance {
		return fmt.Errorf("%s already has a stop or reboot in progress", name)
	}
	if err := d.executionAllowed(owner); err != nil {
		return err
	}
	if d.Controls.VMBlocked(instance) {
		return fmt.Errorf("the network of %s is blocked, and a reboot would end the block", name)
	}
	reboot := guestReboot{instance: instance}
	if v.PreviousBoot {
		text, err := json.Marshal(v.Pol())
		if err != nil {
			return err
		}
		reboot.recoveryPolicy = string(text)
	}
	if d.guestReboots == nil {
		d.guestReboots = make(map[string]guestReboot)
	}
	d.guestReboots[name] = reboot
	return nil
}

// The guest powers itself off after the request is acknowledged. Wait for that
// exact lifetime, then serialize the identity check and new start. A reused name
// never authorizes stopping or restarting its replacement.
func (d *Daemon) guestRestartStep(name string, owner int, instance string) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	reboot := d.guestReboots[name]
	if instance == "" || reboot.instance != instance || d.hostStops[name] != 0 {
		return false, fmt.Errorf("the reboot of %s was cancelled", name)
	}
	sv, ok := d.saved().Get(name)
	if !ok || sv.Owner != owner || sv.Instance != instance {
		return false, fmt.Errorf("%s was removed or replaced during its reboot", name)
	}
	if current, ok := d.VMs.ByName(name); ok && (current.Instance != instance || current.Owner != owner) {
		return false, fmt.Errorf("%s was replaced during its reboot", name)
	}
	if err := d.executionAllowed(owner); err != nil {
		return false, err
	}
	info, live, err := d.helperVM(name)
	if err != nil {
		return false, err
	}
	if live {
		if info.Instance != instance || info.OwnerUID == nil || *info.OwnerUID != owner {
			return false, fmt.Errorf("%s is a different live VM instance", name)
		}
		return false, nil
	}
	delete(d.guestReboots, name)
	d.VMs.Remove(name)
	text, boot := sv.Policy, ""
	if reboot.recoveryPolicy != "" {
		text, boot = reboot.recoveryPolicy, helperipc.VaultBootPrevious
	}
	resp := d.startLocked(owner, owner, text, sv.Image, sv.Forget, nil, startOptions{boot: boot})
	if resp.Error != "" {
		return false, errors.New(resp.Error)
	}
	return true, nil
}
