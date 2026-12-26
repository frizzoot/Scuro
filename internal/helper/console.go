package helper

import (
	"fmt"
	"io"
	"net"
	"time"

	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

// serveConsole answers OpConsole: after one Response it joins c to the serial
// console of the VM req.Name until either side ends. One client at a time
// may be attached to a VM, so two people never type into the same prompt.
// The connection is already known to come from the daemon (see handle); the
// daemon has checked that the caller may manage the VM.
func (s *Server) serveConsole(c *net.UnixConn, req helperipc.Request) {
	reply := func(err error) {
		var resp helperipc.Response
		if err != nil {
			resp.Error = err.Error()
		}
		c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		proto.WriteMax(c, helperipc.TypeResponse, resp, helperipc.MaxFrame)
		c.SetDeadline(time.Time{})
	}
	if err := helperipc.CheckHelperFields(req); err != nil {
		reply(err)
		return
	}
	r, err := s.lockVMCommand(req.Name, req.ExpectedInstance)
	if err != nil {
		reply(err)
		return
	}
	release, err := s.claimConsole(r)
	if err != nil {
		r.qmpMu.Unlock()
		reply(err)
		return
	}
	defer release()
	g, err := dialVM(r.consoleSock, r.uid, 2*time.Second)
	r.qmpMu.Unlock()
	if err != nil {
		reply(fmt.Errorf("helper: the console of %s is not ready: %w", req.Name, err))
		return
	}
	defer g.Close()
	reply(nil)
	s.log.Info("console attached", "name", req.Name)
	defer s.log.Info("console detached", "name", req.Name)
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		io.Copy(dst, src)
		done <- struct{}{}
	}
	go cp(g, c)
	go cp(c, g)
	<-done // whichever side ends first ends the session; the deferred closes stop the other copy
}

// claimConsole marks the console of a running VM as in use and returns the
// function that frees it again.
func (s *Server) claimConsole(r *running) (release func(), err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name := r.info.Name
	switch {
	case r.consoleSock == "":
		return nil, fmt.Errorf("helper: %s has no interactive console (only imported disk images do). See its log with: scuro logs %s", name, name)
	case r.consoleBusy:
		return nil, fmt.Errorf("helper: the console of %s is already open in another terminal", name)
	}
	r.consoleBusy = true
	return func() {
		s.mu.Lock()
		r.consoleBusy = false
		s.mu.Unlock()
	}, nil
}
