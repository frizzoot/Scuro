package agent

import (
	"errors"
	"net"
	"sync"
	"syscall"
	"time"

	"scuro/internal/policy"
	"scuro/internal/proto"
)

// ShutdownGrace is how long the workload gets to exit after SIGTERM before it
// is killed, on a clean stop from the host (scuro stop). The host waits longer
// than this, so the agent still wipes GPU memory and powers off by itself.
const ShutdownGrace = 10 * time.Second

// ErrShutdownRequested is returned by StartWorkload when the host asked the VM
// to stop before its workload started.
var ErrShutdownRequested = errors.New("the host asked this VM to stop before its workload started")

// shutdownState tracks a clean stop. The workload's process group gets
// SIGTERM, then SIGKILL after the grace period; when it has exited, PID 1 goes
// on exactly as if it had exited by itself: wipe GPU memory, then power off.
type shutdownState struct {
	mu        sync.Mutex
	requested bool
	pid       int // the workload's pid (and process group), 0 before it starts
	kill      func(pid int, sig syscall.Signal) error
	grace     time.Duration
}

var shutdown = &shutdownState{kill: killGroup, grace: ShutdownGrace}

// OnShutdown, when set, runs once when the host asks for a clean stop and
// there is no workload to signal. The agent in an imported VM uses it to ask
// the guest's own init to power off.
var OnShutdown func()

func killGroup(pid int, sig syscall.Signal) error { return syscall.Kill(-pid, sig) }

// request starts a clean stop. It is idempotent.
func (s *shutdownState) request() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.requested {
		return
	}
	s.requested = true
	if s.pid > 0 {
		s.signalLocked()
	} else if OnShutdown != nil {
		go OnShutdown()
	}
}

// started records the workload's pid. It reports false, after starting the
// stop, if a stop was requested while the workload was being started.
func (s *shutdownState) started(pid int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pid = pid
	if s.requested {
		s.signalLocked()
		return false
	}
	return true
}

func (s *shutdownState) pending() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requested
}

func (s *shutdownState) signalLocked() {
	pid := s.pid
	Logf("clean stop requested by the host: sending SIGTERM to the workload (killed in %s if still running)", s.grace)
	s.kill(pid, syscall.SIGTERM)
	time.AfterFunc(s.grace, func() { s.kill(pid, syscall.SIGKILL) })
}

// handleShutdown answers a clean stop request from the host on ServicePort.
// Only the host may ask (ServeInbound has already checked the peer is the
// host CID and, with a secure channel, that the stream is the router's), and
// the request carries nothing else.
func handleShutdown(c net.Conn, hdr proto.InboundHeader) {
	if hdr.From != policy.PeerHost || hdr.Port != 0 || hdr.Attest != nil {
		return
	}
	proto.Write(c, proto.TypeShutdownReply, proto.ConnectReply{Code: proto.CodeOK})
	shutdown.request()
}
