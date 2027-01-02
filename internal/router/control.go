package router

import (
	"context"
	"net"
)

type dataOperation struct {
	from, to *VM
	close    func()
	cut      bool
	kind     operationKind
}
type dataOperationKey struct{}

type operationKind int

const (
	workloadOperation operationKind = iota
	// bootstrapOperation carries no workload traffic yet; see dataContext.
	bootstrapOperation
	// managementOperation is a command, a copy or a login from this host. The
	// block of one VM leaves it open. The blocks of a user or the host do not.
	managementOperation
)

// blocked reports whether the safety controls refuse a stream of vm now.
func (r *Router) blocked(vm *VM, kind operationKind) bool {
	if vm == nil {
		return false
	}
	return r.TrafficBlocked != nil && r.TrafficBlocked(vm.Owner) ||
		kind != managementOperation && r.VMBlocked != nil && r.VMBlocked(vm.Instance)
}

// dataContext registers before any workload dial. The initial protocol exchange
// may remain available while blocked, solely to serve authenticated bootstrap.
// A stream registers once: when it goes on to workload traffic, the same
// operation loses its exception, or is cut.
func (r *Router) dataContext(parent context.Context, c net.Conn, from, to *VM, kind operationKind) (context.Context, func(), bool) {
	if op, _ := parent.Value(dataOperationKey{}).(*dataOperation); op != nil && op.from == from && to == nil && kind != bootstrapOperation {
		r.dataMu.Lock()
		op.kind = kind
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
	op := &dataOperation{from: from, to: to, kind: kind, close: func() { cancel(); c.Close() }}
	r.dataMu.Lock()
	if r.data == nil {
		r.data = map[*dataOperation]struct{}{}
	}
	r.data[op] = struct{}{}
	allowed := kind == bootstrapOperation || !r.dataBlocked(op)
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
	return r.blocked(op.from, op.kind) || r.blocked(op.to, op.kind)
}
func (r *Router) bindDataTarget(ctx context.Context, target *VM) bool {
	r.dataMu.Lock()
	defer r.dataMu.Unlock()
	op, _ := ctx.Value(dataOperationKey{}).(*dataOperation)
	if op == nil {
		return !r.blocked(target, workloadOperation)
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
		if !op.cut && op.kind != bootstrapOperation && r.dataBlocked(op) {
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
