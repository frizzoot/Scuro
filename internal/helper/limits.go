package helper

import (
	"fmt"
	"strings"

	"scuro/internal/helperipc"
	"scuro/internal/limits"
	"scuro/internal/policy"
)

// allocated is what the policies of all running and paused VMs give to their
// guests, without the VM except. s.mu must be held.
func (s *Server) allocated(except string) (sum limits.Limits) {
	for name, r := range s.vms {
		if name != except {
			sum.VCPUs += r.resources.VCPUs
			sum.MemoryMiB += r.resources.MemoryMiB
		}
	}
	return sum
}

func resourcesOf(p *policy.Policy) limits.Limits {
	return limits.Limits{VCPUs: p.Resources.VCPUs, MemoryMiB: p.Resources.MemoryMiB}
}

// limitProblems compares a start with the limits of this host. The file is
// read each time, so a change needs no restart. s.mu must be held.
func (s *Server) limitProblems(p *policy.Policy) ([]string, error) {
	if s.cfg.LimitsFile == "" {
		return nil, nil
	}
	l, err := limits.Load(s.cfg.LimitsFile, s.cfg.requireRoot())
	if err != nil {
		return nil, fmt.Errorf("helper: no VM can start, because the limits of this host cannot be read: %w", err)
	}
	return l.Problems(p.Name, s.allocated(p.Name), resourcesOf(p)), nil
}

// checkLimits refuses a start that the limits do not allow. s.mu must be held.
func (s *Server) checkLimits(p *policy.Policy) error {
	problems, err := s.limitProblems(p)
	if err != nil {
		return err
	}
	if len(problems) > 0 {
		return fmt.Errorf("helper: over the limits of this host: %s. Stop another VM or lower the policy's resources", strings.Join(problems, ". "))
	}
	return nil
}

// hostLimits answers OpLimits with sums only, never with the names of VMs.
func (s *Server) hostLimits() (*helperipc.HostLimits, error) {
	var l limits.Limits
	if s.cfg.LimitsFile != "" {
		var err error
		if l, err = limits.Load(s.cfg.LimitsFile, s.cfg.requireRoot()); err != nil {
			return nil, fmt.Errorf("helper: cannot read the limits of this host: %w", err)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sum := s.allocated("")
	return &helperipc.HostLimits{VCPULimit: l.VCPUs, MemoryMiBLimit: l.MemoryMiB,
		VCPUsAllocated: sum.VCPUs, MemoryMiBAllocated: sum.MemoryMiB, VMs: len(s.vms)}, nil
}
