package helper

import (
	"scuro/internal/chansec"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

// Only the authenticated daemon socket can reach this operation. The blob is
// opaque to root: the daemon validates its schema. Root supplies the live tuple
// and never permits a record to cross an instance or router-key boundary.
func (s *Server) runtimeRecord(req helperipc.Request) helperipc.Response {
	fail := func(message string) helperipc.Response { return helperipc.Response{Error: message} }
	if !policy.ValidName(req.Name) || req.ExpectedInstance == "" || len(req.Runtime) > helperipc.MaxRuntimeRecord {
		return fail("helper: invalid runtime record request")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.vms[req.Name]
	if r == nil || r.info.Instance != req.ExpectedInstance || r.info.PID == 0 ||
		(r.info.State != helperipc.StateRunning && r.info.State != helperipc.StatePaused) || r.info.OwnerUID == nil {
		return fail("helper: runtime record requires the exact live VM instance")
	}
	if r.trustKey != "" && (s.routerKey == nil || r.trustKey != chansec.EncodePin(s.routerKey.Public)) {
		return fail("helper: this VM was booted with a different router identity; reconnection is unavailable")
	}
	if req.Op == helperipc.OpRuntimeSave {
		if len(req.Runtime) == 0 || req.TrustKey != r.trustKey {
			return fail("helper: runtime record router identity does not match this VM")
		}
		r.runtime = append([]byte(nil), req.Runtime...)
	} else if len(r.runtime) == 0 {
		return fail("helper: this VM has no recovery record; retained without re-enrollment")
	}
	out := helperipc.Response{VMs: []helperipc.VMInfo{r.info}}
	if req.Op == helperipc.OpRuntimeLoad {
		out.Runtime = append([]byte(nil), r.runtime...)
		out.RuntimeTrust = r.trustKey
	}
	return out
}
