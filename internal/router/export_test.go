package router

import (
	"bytes"
	"context"
	"net"

	"scuro/internal/channelkey"
)

// pinAK pins ak if no attestation key is pinned yet and reports whether ak is
// the pinned key afterwards.
func (v *VM) pinAK(ak []byte) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.ak == nil {
		v.ak = append([]byte(nil), ak...)
	}
	return bytes.Equal(v.ak, ak)
}

// enroll pins k if no key is pinned yet and reports whether k is the pinned
// key afterwards.
func (v *VM) enroll(k channelkey.PublicKey) bool {
	if len(k) != channelkey.PublicKeySize {
		return false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.key == nil {
		v.key = k
	}
	return v.key.Equal(k)
}

// Handle serves one connection from vm until it closes.
func (r *Router) Handle(c net.Conn, vm *VM) { r.handleContext(context.Background(), c, vm) }

// ServeHost is ServeHostInstance without an expected instance.
func (r *Router) ServeHost(c net.Conn, name string, port int, reply func(code string) error) {
	r.ServeHostInstance(c, name, "", port, false, false, reply)
}

// accept serves one connection from vm with no cleanup callback.
func (r *Router) accept(c net.Conn, vm *VM) { r.acceptContext(context.Background(), c, vm, func() {}) }

// dialFromHost connects the host to port in the VM called name.
func (r *Router) dialFromHost(name string, port int) (string, net.Conn, *VM) {
	target, _ := r.VMs.ByName(name)
	return r.dialFromHostTarget(context.Background(), target, port, false)
}
