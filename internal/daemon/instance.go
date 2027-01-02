package daemon

import (
	"fmt"
	"time"

	"scuro/internal/helperipc"
)

// stopInstance is the deliberately clean-only stop used by a scoped host
// session. A reused name never authorizes shutdown or a forced fallback.
func (d *Daemon) stopInstance(uid int, req helperipc.Request) helperipc.Response {
	fail := func(err error) helperipc.Response { return helperipc.Response{Error: err.Error()} }
	timeout, err := stopTimeout(req.Timeout)
	if err != nil {
		return fail(err)
	}
	if req.Force {
		// Turn off this instance at once. The instance is checked when the
		// name is reserved for the stop and again by the helper as it acts,
		// so a VM that took the name meanwhile is never touched.
		note, err := d.stopVMInstance(uid, req.Name, true, timeout, req.ExpectedInstance)
		if err != nil {
			return fail(err)
		}
		return helperipc.Response{Log: note}
	}
	d.mu.Lock()
	// With the lock, the VM that is checked is the one that is stopped.
	if err := d.canManage(uid, req.Name); err != nil {
		d.mu.Unlock()
		return fail(err)
	}
	v, ok := d.VMs.ByName(req.Name)
	if !ok || v.Instance != req.ExpectedInstance {
		d.mu.Unlock()
		return fail(fmt.Errorf("%s is a different VM instance", req.Name))
	}
	if err := d.executionAllowedName(req.Name); err != nil {
		d.mu.Unlock()
		return fail(err)
	}
	info, live, err := d.helperVM(req.Name)
	if err != nil || !live || info.Instance != req.ExpectedInstance || d.ShutdownInstance == nil {
		d.mu.Unlock()
		return fail(fmt.Errorf("%s cannot be shut down cleanly", req.Name))
	}
	finishStop := d.beginHostStop(req.Name)
	defer finishStop()
	if info.State == helperipc.StatePaused {
		resp, err := d.Helper.Do(helperipc.Request{Op: helperipc.OpResume, Name: req.Name, ExpectedInstance: req.ExpectedInstance})
		if err != nil || resp.Error != "" {
			d.mu.Unlock()
			return fail(fmt.Errorf("%s was paused, and could not be resumed to shut it down", req.Name))
		}
	}
	d.mu.Unlock()
	// The router asks this boot only. A guest that does not answer, or takes
	// its time to stop, must not hold up other VMs.
	err = d.ShutdownInstance(req.Name, req.ExpectedInstance)
	if err != nil {
		return fail(err)
	}
	deadline := time.Now().Add(timeout)
	for {
		d.mu.Lock()
		info, live, err = d.helperVM(req.Name)
		if err == nil && !live {
			if current, ok := d.VMs.ByName(req.Name); ok && current.Instance != req.ExpectedInstance {
				d.mu.Unlock()
				return fail(fmt.Errorf("%s was replaced during shutdown", req.Name))
			}
			d.VMs.Remove(req.Name)
			d.dropForgotten(req.Name)
			d.mu.Unlock()
			return helperipc.Response{}
		}
		d.mu.Unlock()
		if err != nil || info.Instance != req.ExpectedInstance {
			return fail(fmt.Errorf("%s changed during the shutdown, so it is unknown which VM stopped. Nothing was removed", req.Name))
		}
		if time.Now().After(deadline) {
			return fail(fmt.Errorf("%s did not stop cleanly. It was not forced off", req.Name))
		}
		time.Sleep(stopPoll)
	}
}
