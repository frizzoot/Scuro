package router

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"time"

	"scuro/internal/policy"
	"scuro/internal/proto"
)

// terminalIdle is the idle limit of a session with a terminal. Nobody may type
// in an open shell for hours, and the end of the VM or of the caller closes it.
const terminalIdle = 24 * time.Hour

// noExecReply is the outcome of a request that the agent of target did not
// answer. The agent starts a command before it replies, so a lost reply says
// nothing about the command.
func (r *Router) noExecReply(parent context.Context, target *VM, req proto.ExecRequest, err error) proto.ConnectReply {
	// An agent from before terminals cannot read a request with a size and closes
	// the connection, so nothing ran. Two checks, which start nothing, confirm
	// that this is such an agent: it answers only the one without a size.
	if req.Size != nil && errors.Is(err, io.EOF) {
		ctx, cancel := context.WithTimeout(parent, r.DialTimeout/2)
		defer cancel()
		check := func(size *proto.ExecSize) error {
			c, err := r.dialVM(ctx, target)
			if err != nil {
				return err
			}
			defer c.Close()
			defer context.AfterFunc(ctx, func() { c.Close() })()
			if err := proto.Write(c, proto.TypeInboundHeader, proto.InboundHeader{From: policy.PeerHost, Exec: &proto.ExecRequest{Kind: proto.ExecCheck, Size: size}}); err != nil {
				return err
			}
			return proto.Read(c, proto.TypeExecReply, &proto.ConnectReply{})
		}
		if errors.Is(check(req.Size), io.EOF) && check(nil) == nil {
			return proto.ConnectReply{Code: proto.CodeUnsupported}
		}
	}
	rep := proto.ConnectReply{Code: proto.CodeUnconfirmed, Message: proto.LostExecReply("the guest agent", req.Kind)}
	if req.Kind == proto.ExecCheck {
		rep.Code = proto.CodeConnectFailed // a check changes nothing, so it can be sent again
	}
	return rep
}

// ServeHostExec joins a connection from the host (`scuro exec`, `scuro cp`) to
// the guest agent of the named VM, to run a command or copy files, if that
// VM's policy has host_exec on. Like ServeHost it reports the outcome through
// reply before any stream data, and it does not close c. The router only
// carries the stream: it neither reads nor keeps the command's input or
// output. Policy is checked again for every open session when rules change, so
// taking host_exec away ends them. A nonempty expected binds the request to
// the helper-issued instance, refusing a reused name before opening the stream.
func (r *Router) ServeHostExec(c net.Conn, name, expected string, req proto.ExecRequest, reply func(code, msg string) error) {
	target, ok := r.VMs.ByName(name)
	if !ok || (expected != "" && target.Instance != expected) || (r.TrafficBlocked != nil && r.TrafficBlocked(target.Owner)) {
		reply(proto.CodeDenied, "")
		return
	}
	kind := req.Kind
	if kind == "" {
		kind = proto.ExecRun
	}
	if !target.Pol().Network.HostExec {
		r.Log.Warn("exec: refused: the VM's policy has no host_exec", "audit", true, "to_vm", name, "kind", kind)
		reply(proto.CodeDenied, proto.MsgHostExecOff)
		return
	}
	if err := req.Validate(); err != nil {
		code := proto.CodeBadRequest
		if errors.Is(err, proto.ErrUnknownKind) {
			code = proto.CodeUnsupported
		}
		reply(code, err.Error())
		return
	}
	parent, done, allowed := r.dataContext(context.Background(), c, nil, target, false)
	defer done()
	if !allowed || !r.bindDataTarget(parent, target) {
		reply(proto.CodeDenied, "workload networking is blocked by host controls")
		return
	}
	if !target.acquire(r.MaxOpenPerVM) {
		reply(proto.CodeRateLimited, "")
		return
	}
	defer target.release()
	ctx, cancel := context.WithTimeout(parent, r.DialTimeout)
	defer cancel()
	out, err := r.dialVM(ctx, target)
	if err != nil {
		r.Log.Warn("exec: vm dial failed", "to_vm", name, "err", err)
		reply(proto.CodeConnectFailed, "the VM does not answer (still booting?)")
		return
	}
	defer out.Close()
	stopClose := context.AfterFunc(parent, func() { out.Close() })
	defer stopClose()
	out.SetDeadline(time.Now().Add(r.DialTimeout))
	if err := proto.Write(out, proto.TypeInboundHeader, proto.InboundHeader{From: policy.PeerHost, Exec: &req}); err != nil {
		reply(proto.CodeConnectFailed, "the VM does not answer")
		return
	}
	var rep proto.ConnectReply
	if err := proto.Read(out, proto.TypeExecReply, &rep); err != nil {
		rep = r.noExecReply(parent, target, req, err)
	}
	out.SetDeadline(time.Time{})
	prog := ""
	if len(req.Argv) > 0 {
		prog = filepath.Base(req.Argv[0])
	}
	level := "info"
	if rep.Code != proto.CodeOK {
		level = "warn"
	}
	if level == "warn" {
		r.Log.Warn("exec", "audit", true, "to_vm", name, "kind", kind, "program", prog, "code", rep.Code)
	} else {
		r.Log.Info("exec", "audit", true, "to_vm", name, "kind", kind, "program", prog, "code", rep.Code)
	}
	if rep.Code != proto.CodeOK {
		reply(rep.Code, rep.Message)
		return
	}
	st := &stream{to: target, exec: true, close: func() { c.Close(); out.Close() }}
	r.track(st)
	defer r.untrack(st)
	if !st.allowedNow() {
		reply(proto.CodeDenied, "")
		return
	}
	if reply(proto.CodeOK, "") != nil {
		return
	}
	if kind == proto.ExecCheck {
		return
	}
	idle := r.IdleTimeout
	if kind == proto.ExecTTY {
		idle = max(idle, terminalIdle)
	}
	spliceExec(c, out, idle)
}
