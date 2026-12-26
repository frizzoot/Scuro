package router

import (
	"context"
	"fmt"
	"time"

	"scuro/internal/policy"
	"scuro/internal/proto"
)

// Shutdown asks the agent of the VM called name for a clean stop: it stops
// the workload, wipes GPU memory and powers the VM off. It returns once the
// agent has agreed; the caller waits for the VM to exit. It goes over the
// same link as every other host stream to the VM, so with a secure channel
// only this router can ask.
func (r *Router) Shutdown(name string) error {
	return r.ShutdownInstance(name, "")
}

// ShutdownInstance addresses only the selected helper-issued lifetime.
func (r *Router) ShutdownInstance(name, expected string) error {
	target, ok := r.VMs.ByName(name)
	if !ok || (expected != "" && target.Instance != expected) {
		return fmt.Errorf("%s is not running", name)
	}
	ctx, cancel := context.WithTimeout(context.Background(), r.DialTimeout)
	defer cancel()
	conn, err := r.dialVM(ctx, target)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(r.DialTimeout))
	if err := proto.Write(conn, proto.TypeInboundHeader, proto.InboundHeader{From: policy.PeerHost, Shutdown: true}); err != nil {
		return err
	}
	var rep proto.ConnectReply
	if err := proto.Read(conn, proto.TypeShutdownReply, &rep); err != nil {
		return fmt.Errorf("no answer from the VM's agent (an image built before clean stop?): %w", err)
	}
	if rep.Code != proto.CodeOK {
		return fmt.Errorf("the VM's agent refused to stop: %s", rep.Code)
	}
	return nil
}
