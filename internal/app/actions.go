package app

import (
	"fmt"

	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// Change is one action on a named thing.
type Change struct {
	Req helperipc.Request
	// Question is asked before the change when it cannot be undone or
	// interrupts a workload; empty when the change needs no question. It has
	// no [y/N] suffix: the front end adds its own.
	Question string
	Busy     string // while it runs: "stopping web-1"
	Done     string // when it worked: "stopped web-1"
}

// Dash turns a change into the dashboard's action and prompt.
func (c Change) Dash() (DashAction, string) {
	q := c.Question
	if q != "" {
		q += " [y/N]"
	}
	return DashAction{Req: c.Req, Busy: c.Busy, Done: c.Done}, q
}

func ChangeStartSaved(name string) Change {
	n := term.Clean(name)
	return Change{Req: helperipc.Request{Op: helperipc.OpStartSaved, Name: name}, Busy: "starting " + n, Done: "Started " + n}
}

func ChangePause(name string) Change {
	n := term.Clean(name)
	return Change{Req: helperipc.Request{Op: helperipc.OpPause, Name: name}, Busy: "pausing " + n, Done: "Paused " + n}
}

func ChangeResume(name string) Change {
	n := term.Clean(name)
	return Change{Req: helperipc.Request{Op: helperipc.OpResume, Name: name}, Busy: "resuming " + n, Done: "Resumed " + n}
}

// ChangeStop stops a VM cleanly, waiting up to timeout seconds (0: the
// default) before turning it off, or turns it off at once with force.
func ChangeStop(name string, force bool, timeout int) Change {
	n := term.Clean(name)
	if timeout == 0 {
		timeout = helperipc.DefaultStopTimeout
	}
	req := helperipc.Request{Op: helperipc.OpStop, Name: name, Force: force, Timeout: timeout}
	if force {
		return Change{Req: req, Question: fmt.Sprintf("Force stop %s now? Unsaved work may be lost.", n),
			Busy: "turning off " + n, Done: "Turned off " + n}
	}
	return Change{Req: req, Question: fmt.Sprintf("Stop %s? Scuro may force power-off if shutdown fails or exceeds %d seconds.", n, timeout),
		Busy: "stopping " + n, Done: "Stopped " + n}
}

// ChangeRestart stops a VM like changeStop and boots it again.
func ChangeRestart(name string, force bool, timeout int) Change {
	n := term.Clean(name)
	if timeout == 0 {
		timeout = helperipc.DefaultStopTimeout
	}
	return Change{Req: helperipc.Request{Op: helperipc.OpRestart, Name: name, Force: force, Timeout: timeout},
		Question: fmt.Sprintf("Restart %s? Scuro discards scratch data and may force power-off if shutdown fails.", n),
		Busy:     "restarting " + n, Done: "Restarted " + n}
}

// ChangeRemoveVM removes a stopped saved VM.
func ChangeRemoveVM(name string) Change { return ChangeRemoveLabeled(name, name) }

// ChangeRemoveLabeled removes a stopped saved VM, and names it by its label
// and its hostname in the question.
func ChangeRemoveLabeled(name, label string) Change {
	n := term.Clean(name)
	return Change{Req: helperipc.Request{Op: helperipc.OpRemove, Name: name},
		Question: fmt.Sprintf("Remove %s and its saved policy? Scuro keeps any vault or imported disk.", LabelAndHost(label, name)),
		Busy:     "removing " + n, Done: "Removed " + n}
}

func ChangeRemoveImage(name string) Change {
	n := term.Clean(name)
	return Change{Req: helperipc.Request{Op: helperipc.OpImageRemove, Name: name},
		Question: fmt.Sprintf("Remove the image %s? VMs cannot start from it until it is built or imported again.", n),
		Busy:     "removing the image " + n, Done: "Removed the image " + n}
}

// ChangeRemoveVault deletes a vault and its key. vmSaved says whether a saved
// VM still uses it, which changes what the deletion means.
func ChangeRemoveVault(name string, vmSaved bool) Change {
	n := term.Clean(name)
	q := fmt.Sprintf("Remove the vault of %s and its key permanently? The data cannot be recovered without a usable backup.", n)
	if vmSaved {
		q = fmt.Sprintf("Remove the vault of %s and its key permanently? Recovery requires a usable backup. The VM starts with an empty vault.", n)
	}
	return Change{Req: helperipc.Request{Op: helperipc.OpVaultRemove, Name: name}, Question: q,
		Busy: "removing the vault of " + n, Done: "Removed the vault of " + n}
}

func ChangeRemoveDisk(name string) Change {
	n := term.Clean(name)
	return Change{Req: helperipc.Request{Op: helperipc.OpDiskRemove, Name: name},
		Question: fmt.Sprintf("Remove the disk of %s permanently? All data on it is lost. The next start copies the image again.", n),
		Busy:     "removing the disk of " + n, Done: "Removed the disk of " + n}
}

// ChangeRemoveSecret deletes a stored secret; usedBy names the VMs whose
// policies use it.
func ChangeRemoveSecret(name string, usedBy []string) Change {
	n := term.Clean(name)
	q := fmt.Sprintf("Remove the secret %s? This cannot be undone.", n)
	if len(usedBy) > 0 {
		q = fmt.Sprintf("Remove the secret %s? These VMs use it: %s. Their requests then fail.", n, term.CleanList(usedBy))
	}
	return Change{Req: helperipc.Request{Op: helperipc.OpSecretRemove, Name: name}, Question: q,
		Busy: "removing the secret " + n, Done: "Removed the secret " + n}
}

// ChangeControl applies a workload control (block networking, pause) to the
// caller's VMs, or every VM with all.
func ChangeControl(action string, all bool) Change {
	return Change{Req: helperipc.Request{Op: helperipc.OpControl, ControlAction: action, All: all},
		Busy: "changing the network block or VM pause"}
}

// ChangeVMNetwork blocks or restores the network of one running VM: the boot v
// shows, and no later one.
func ChangeVMNetwork(v helperipc.VMInfo, block bool) Change {
	n := term.Clean(v.Name)
	c := Change{Req: helperipc.Request{Op: helperipc.OpControl, ControlAction: helperipc.ControlNetworkRestore, Name: v.Name, ExpectedInstance: v.Instance},
		Question: fmt.Sprintf("Restore the network of %s? Its policy still applies. Other blocks and pauses stay active.", n),
		Busy:     "restoring the network of " + n, Done: "Restored the network of " + n}
	if block {
		c.Req.ControlAction = helperipc.ControlNetworkBlock
		c.Question = fmt.Sprintf("Block the network of %s until it is restored or the VM stops? Open connections close, also forwards. scuro ssh, exec and cp keep working.", n)
		c.Busy, c.Done = "blocking the network of "+n, "Blocked the network of "+n
	}
	return c
}

// A daemon call the model wants made. The loop runs it off to the side and
// sends the answer back as a dashResult.
type DashAction struct {
	Req helperipc.Request
	// Local: not a daemon request; the loop runs the operation named by
	// req.Op itself, with argv as its arguments.
	Local bool
	Argv  []string
	Busy  string // shown while it runs, e.g. "stopping web-1"
	// Tgt pins a VM action to the VM and state the question was about; start
	// refuses it if the VM changed since.
	Tgt  Target
	Done string // shown when it worked
	// Seq numbers a read, so an answer older than one already shown can be
	// dropped (see refreshGate).
	Seq uint64
	// Poll marks a timer read. A read the user asked for (a key, opening a
	// section) is not a poll, so it never answers from a cache.
	Poll      bool
	Attention *AttnItem // resource to focus after this read
	// Project is the project a new VM joins: the path of its file. Empty:
	// none.
	Project string
	// Connect asks for an SSH session to the boot that a start started,
	// once the start has worked.
	Connect bool
}

// Target pins an action to the VM it was asked about, as that VM was when
// the question was shown, so a refresh between the question and the answer
// cannot send it to another VM or to a VM that has since changed.
type Target struct {
	Name  string
	State string
	Pid   int
}

// Stale says why the VM is no longer the one the question was about ("" when
// it still is). The daemon checks the owner again when the request arrives.
func (t Target) Stale(vms []helperipc.VMInfo) string {
	if t.Name == "" {
		return ""
	}
	v, ok := VMOfName(vms, t.Name)
	if !ok {
		return term.Clean(t.Name) + " no longer exists"
	}
	if st := State(v); st != t.State {
		return fmt.Sprintf("%s is now %s", term.Clean(t.Name), st)
	}
	if v.PID != t.Pid {
		return term.Clean(t.Name) + " was restarted"
	}
	return ""
}
