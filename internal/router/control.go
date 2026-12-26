package router

import (
	"context"
	"net"
)

type dataOperation struct {
	from, to  *VM
	close     func()
	cut       bool
	bootstrap bool // no workload traffic yet; see dataContext
}
type dataOperationKey struct{}

// dataContext registers before any workload dial. The initial protocol exchange
// may remain available while blocked, solely to serve authenticated bootstrap.
// A stream registers once: when it goes on to workload traffic, the same
// operation loses its exception, or is cut.
func (r *Router) dataContext(parent context.Context, c net.Conn, from, to *VM, bootstrap bool) (context.Context, func(), bool) {
	if op, _ := parent.Value(dataOperationKey{}).(*dataOperation); op != nil && op.from == from && to == nil && !bootstrap {
		r.dataMu.Lock()
		op.bootstrap = false
		allowed := !op.cut && !r.dataBlocked(op)
		if !allowed {
			op.cut = true
		}
		r.dataMu.Unlock()
		if !allowed {
			op.close()
		}
		return parent, func() {}, allowed
	}
	ctx, cancel := context.WithCancel(parent)
	op := &dataOperation{from: from, to: to, bootstrap: bootstrap, close: func() { cancel(); c.Close() }}
	r.dataMu.Lock()
	if r.data == nil {
		r.data = map[*dataOperation]struct{}{}
	}
	r.data[op] = struct{}{}
	allowed := bootstrap || !r.dataBlocked(op)
	if !allowed {
		op.cut = true
	}
	r.dataMu.Unlock()
	if !allowed {
		op.close()
	}
	done := func() { r.dataMu.Lock(); delete(r.data, op); r.dataMu.Unlock(); cancel() }
	return context.WithValue(ctx, dataOperationKey{}, op), done, allowed
}
func (r *Router) dataBlocked(op *dataOperation) bool {
	return r.TrafficBlocked != nil && ((op.from != nil && r.TrafficBlocked(op.from.Owner)) || (op.to != nil && r.TrafficBlocked(op.to.Owner)))
}
func (r *Router) bindDataTarget(ctx context.Context, target *VM) bool {
	r.dataMu.Lock()
	defer r.dataMu.Unlock()
	op, _ := ctx.Value(dataOperationKey{}).(*dataOperation)
	if op == nil {
		return r.TrafficBlocked == nil || !r.TrafficBlocked(target.Owner)
	}
	op.to = target
	return !op.cut && !r.dataBlocked(op) && ctx.Err() == nil
}

// CutBlocked interrupts handshakes, pending DNS/dials and active data streams.
// It never closes router listeners or management/enrollment connections. A
// stream still in its bootstrap exchange is cut when it asks for more.
func (r *Router) CutBlocked() int {
	r.dataMu.Lock()
	var cut []func()
	for op := range r.data {
		if !op.cut && !op.bootstrap && r.dataBlocked(op) {
			op.cut = true
			cut = append(cut, op.close)
		}
	}
	r.dataMu.Unlock()
	for _, close := range cut {
		close()
	}
	return len(cut)
}

// Attach sockets before handshakes or payload release. CutBlocked snapshots
// their close functions under the same lock and closes both ends before return.
func (r *Router) attachDataConn(ctx context.Context, conn net.Conn) bool {
	op, _ := ctx.Value(dataOperationKey{}).(*dataOperation)
	if op == nil {
		return true
	}
	r.dataMu.Lock()
	allowed := !op.cut && !r.dataBlocked(op) && ctx.Err() == nil
	if allowed {
		prior := op.close
		op.close = func() { prior(); conn.Close() }
	}
	r.dataMu.Unlock()
	if !allowed {
		conn.Close()
	}
	return allowed
}
