package router

import (
	"context"
	"fmt"
	"net"
	"time"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/proto"
)

// statsTimeout bounds one health query, so `scuro ps` stays quick when a
// guest is stuck.
const statsTimeout = 2 * time.Second

// Stats asks the agent of the VM called name for its health and resource use.
// It goes over the same link as every other host stream, so with a secure
// channel only this router can ask. Missing/invalid identities are errors;
// the host and image must be rebuilt together when this protocol changes.
func (r *Router) Stats(name string) (*helperipc.VMStats, error) {
	conn, done, err := r.hostStream(name, proto.InboundHeader{From: policy.PeerHost, Stats: true})
	if err != nil {
		return nil, err
	}
	defer done()
	var rep proto.StatsReply
	if err := proto.Read(conn, proto.TypeStatsReply, &rep); err != nil {
		return nil, err
	}
	if err := rep.Build.Validate(); err != nil {
		return nil, fmt.Errorf("agent build identity missing or invalid. Rebuild the image: %w", err)
	}
	return &helperipc.VMStats{ExecReady: rep.ExecReady, AgentBuild: &rep.Build, CPUPercent: rep.CPUPercent, MemUsedMiB: rep.MemUsedMiB, MemTotalMiB: rep.MemTotalMiB,
		ScratchUsed: rep.ScratchUsed, ScratchTotal: rep.ScratchTotal, VaultUsed: rep.VaultUsed, VaultTotal: rep.VaultTotal, NetCheck: rep.NetCheck}, nil
}

// hostStream opens a host stream to the agent of the VM called name and sends
// hdr, all within statsTimeout. The caller reads the reply from the returned
// connection and then calls done.
func (r *Router) hostStream(name string, hdr proto.InboundHeader) (net.Conn, func(), error) {
	target, ok := r.VMs.ByName(name)
	if !ok {
		return nil, nil, fmt.Errorf("%s is not running", name)
	}
	timeout := min(r.DialTimeout, statsTimeout)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	conn, err := r.dialVM(ctx, target)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	done := func() { conn.Close(); cancel() }
	conn.SetDeadline(time.Now().Add(timeout))
	if err := proto.Write(conn, proto.TypeInboundHeader, hdr); err != nil {
		done()
		return nil, nil, err
	}
	return conn, done, nil
}
