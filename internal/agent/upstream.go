package agent

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"scuro/internal/chansec"
	"scuro/internal/proto"
	"scuro/internal/vsock"
	"scuro/internal/workload"
)

// VMDomain marks a proxy destination as another workload rather than an outside
// host, as in http://model-server.scuro:8080/.
const VMDomain = ".scuro"

// HostDomain is the machine the VM runs on (a policy's host_services). It is an
// ordinary router destination, not a workload, so no end-to-end session wraps it.
const HostDomain = "host.scuro"

// RouterUpstream dials the host router over vsock and asks for host:port.
// It returns an error carrying the router's reply code when refused. With an
// end-to-end identity (peer not nil), a stream to another VM is then wrapped
// in a session with that VM's agent, so the router carries only ciphertext.
func RouterUpstream(dial func() (net.Conn, error), peer *chansec.Peer) Upstream {
	return func(host string, port int) (net.Conn, error) {
		c, err := dial()
		if err != nil {
			return nil, err
		}
		c.SetDeadline(time.Now().Add(30 * time.Second))
		req := proto.ConnectRequest{Host: host, Port: port}
		// NAME.scuro is another workload; the router checks both policies.
		// Names are read as the router reads them: SRV.scuro. is srv.scuro.
		plain := strings.TrimSuffix(strings.ToLower(host), ".")
		if name, ok := strings.CutSuffix(plain, VMDomain); ok && plain != HostDomain {
			req = proto.ConnectRequest{VM: name, Port: port}
		}
		if err := proto.Write(c, proto.TypeConnectRequest, req); err != nil {
			c.Close()
			return nil, err
		}
		var rep proto.ConnectReply
		if err := proto.Read(c, proto.TypeConnectReply, &rep); err != nil {
			c.Close()
			return nil, err
		}
		if rep.Code != proto.CodeOK {
			c.Close()
			return nil, fmt.Errorf("router: %s", rep.Code)
		}
		c.SetDeadline(time.Time{})
		if req.VM != "" && peer != nil {
			if strings.Contains(req.VM, ".") {
				// NAME.PEER.scuro is a VM on another host. Its key comes in
				// a certificate from this host's own helper, which checked the
				// other host's signed statement of it; the routers only carried
				// it. Without one the session cannot be trusted, so none runs.
				if len(rep.Cross) == 0 {
					c.Close()
					return nil, fmt.Errorf("no certificate for %s: both VMs need end-to-end encryption, or neither (network.end_to_end)", req.VM)
				}
				return e2eClientCross(peer, c, rep.Cross, req.VM)
			}
			return e2eClient(peer, c, req.VM)
		}
		return c, nil
	}
}

// ServeVMPort connects each local connection to a port in another workload.
func ServeVMPort(l net.Listener, up Upstream, p workload.VMPort) error {
	return serveSome(l, maxProxied, func(c net.Conn) {
		out, err := up(p.VM+VMDomain, p.Port)
		if err != nil {
			Logf("vm port %d: %v", p.Local, err)
			return
		}
		defer out.Close()
		pipe(c, out)
	})
}

// DialRouter connects to the router on the host.
func DialRouter() (net.Conn, error) {
	return vsock.Dial(vsock.CIDHost, proto.PortConnect, 10*time.Second)
}

// ServeInbound accepts VM-to-VM streams that the router forwards to this
// guest and connects them to the local TCP port named in the header. Only
// the host may connect; policy was enforced by the router. With a secure
// channel (ch not nil), the stream must also prove it comes from the router's
// key: without that check any local user on the host could open a vsock
// stream to this guest and reach any port in it, bypassing policy.
//
// With an end-to-end identity (peer not nil), a stream from another VM must
// also open an end-to-end session from that VM's agent, named in the header:
// the router forwards it but cannot read it, and cannot pass one VM off as
// another. Streams from the host (`scuro forward`) end at the host anyway and
// are not wrapped.
//
// A stream whose header carries a nonce instead of a port is an attestation
// request: m answers it with a TPM quote. It is honoured only on a secure
// channel, where the router's key proves the request comes from the host.
func ServeInbound(l net.Listener, peerCID func(net.Conn) uint32, ch *Channel, peer *chansec.Peer, m *Measurer) error {
	StartNetCheck()
	return serve(l, func(raw net.Conn) {
		if peerCID(raw) != vsock.CIDHost {
			return
		}
		c := raw
		if ch != nil {
			tc, err := ch.AcceptSecure(raw)
			if err != nil {
				Logf("inbound stream refused: %v", err)
				return
			}
			defer tc.Close()
			c = tc
		}
		c.SetDeadline(time.Now().Add(handshakeTimeout))
		var hdr proto.InboundHeader
		if err := proto.Read(c, proto.TypeInboundHeader, &hdr); err != nil {
			return
		}
		if hdr.Attest != nil {
			if ch == nil || hdr.From != "host" || hdr.Port != 0 || len(hdr.Attest) < 16 || len(hdr.Attest) > 64 {
				return
			}
			proto.Write(c, proto.TypeAttestReply, m.Attest(hdr.Attest))
			return
		}
		if hdr.Shutdown {
			handleShutdown(c, hdr)
			return
		}
		if hdr.Stats {
			handleStats(c, hdr)
			return
		}
		if hdr.Exec != nil {
			handleExec(c, hdr)
			return
		}
		if hdr.ProbePort != 0 {
			if hdr.From == "host" && hdr.Port == 0 && hdr.ProbePort > 0 && hdr.ProbePort <= 65535 {
				code := proto.CodeServiceUnavailable
				if out, err := dialLocalPort(hdr.ProbePort); err == nil {
					out.Close()
					code = proto.CodeOK
				}
				proto.Write(c, proto.TypeProbeReply, proto.ConnectReply{Code: code})
			}
			return
		}
		if hdr.Port < 1 || hdr.Port > 65535 {
			return
		}
		c.SetDeadline(time.Time{})
		if peer != nil && hdr.From != "host" {
			var tc net.Conn
			var err error
			if strings.Contains(hdr.From, ".") {
				// A VM on a paired host (NAME.PEER): this host's helper vouched
				// for its key in hdr.Cross.
				tc, err = e2eServerCross(peer, c, hdr.Cross, hdr.From)
			} else {
				tc, err = e2eServer(peer, c, hdr.From)
			}
			if err != nil {
				Logf("inbound stream from %s refused: %v", hdr.From, err)
				return
			}
			defer tc.Close()
			c = tc
		}
		out, err := dialLocalPort(hdr.Port)
		if err != nil {
			return
		}
		defer out.Close()
		pipe(c, out)
	})
}

func dialLocalPort(port int) (net.Conn, error) {
	return net.DialTimeout("tcp", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)).String(), 5*time.Second)
}
