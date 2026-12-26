package helper

import (
	"fmt"
	"time"

	"scuro/internal/helperipc"
)

func (s *Server) stop(name, expected string) error {
	r, err := s.lockVMCommand(name, expected)
	if err != nil {
		return err
	}
	if err := qmpQuit(r.qmp, r.uid, 5*time.Second); err != nil {
		s.log.Warn("qmp quit failed; killing", "name", name, "err", err)
		r.cg.kill()
	}
	r.qmpMu.Unlock()
	select {
	case <-r.done:
		return nil
	case <-time.After(15 * time.Second):
		// The path may have been reused since sending the quit command.
		if current, err := s.lockVMCommand(name, r.info.Instance); err == nil {
			current.cg.kill()
			current.qmpMu.Unlock()
		}
	}
	select {
	case <-r.done:
		return nil
	case <-time.After(30 * time.Second):
		return fmt.Errorf("helper: %s did not exit", name)
	}
}

// powerdown presses the ACPI power button of a running VM. A guest with a
// working power-button handler shuts down and powers off, which ends QEMU.
func (s *Server) powerdown(name, expected string) error {
	r, err := s.lockVMCommand(name, expected)
	if err != nil {
		return err
	}
	defer r.qmpMu.Unlock()
	if err := qmpRun(r.qmp, r.uid, "system_powerdown", 5*time.Second); err != nil {
		return fmt.Errorf("helper: could not press the power button of %s: %w", name, err)
	}
	s.log.Info("vm power button pressed", "name", name)
	return nil
}

// setPausedInstance freezes (QMP stop) or thaws (QMP cont) a VM's vCPUs, if
// it is still the instance expected ("" for any). Its memory, GPU, scratch
// disk and keys stay inside the running QEMU: nothing is saved to disk, so
// pausing exposes nothing that running does not.
func (s *Server) setPausedInstance(name string, pause bool, expected string) error {
	r, err := s.lockVMCommand(name, expected)
	if err != nil {
		return err
	}
	defer r.qmpMu.Unlock()
	cmd, state, verb := "cont", helperipc.StateRunning, "resumed"
	if pause {
		cmd, state, verb = "stop", helperipc.StatePaused, "paused"
	}
	if err := qmpRun(r.qmp, r.uid, cmd, 5*time.Second); err != nil {
		return fmt.Errorf("helper: %s could not be %s: %w", name, verb, err)
	}
	s.mu.Lock()
	r.info.State = state
	s.mu.Unlock()
	s.log.Info("vm "+verb, "name", name)
	return nil
}

// lockVMCommand prevents a name-derived QMP or cgroup path from being reused
// through releaseReservation while a command is in progress. It refuses a VM
// that is still starting: its cgroup and sockets may not exist yet, and its
// guest must not run before the start has recorded the image's release.
func (s *Server) lockVMCommand(name, expected string) (*running, error) {
	s.mu.Lock()
	r := s.vms[name]
	s.mu.Unlock()
	if r == nil {
		return nil, fmt.Errorf("helper: %s is not running", name)
	}
	r.qmpMu.Lock()
	s.mu.Lock()
	match := s.vms[name] == r && (expected == "" || r.info.Instance == expected)
	ready := r.ready
	s.mu.Unlock()
	if !match {
		r.qmpMu.Unlock()
		return nil, fmt.Errorf("helper: %s is a different VM instance. No action taken", name)
	}
	if !ready {
		r.qmpMu.Unlock()
		return nil, fmt.Errorf("helper: %s is still starting. Try again when it runs", name)
	}
	return r, nil
}
