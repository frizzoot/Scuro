package router

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"scuro/internal/channelkey"
	"scuro/internal/chansec"
	"scuro/internal/netrules"
	"scuro/internal/policy"
	"scuro/internal/proto"
)

// VM is a running workload as the router sees it.
type VM struct {
	Instance         string // helper-issued lifetime identity, not a name or CID
	HasTPM           bool
	PreviousBoot     bool       // this instance was started with vault recovery
	runtimeMu        sync.Mutex // checkpoint before publishing identity/policy changes
	checkpoint       func([]byte) error
	runtimeForget    bool
	runtimeNoInspect bool
	recoveredAt      time.Time // budgets with unknown use fail closed in this window
	Name             string
	CID              uint32
	// Policy is the policy the VM started with. Read the one in force with
	// Pol: the network rules can be replaced while the VM runs.
	Policy *policy.Policy
	// Secure means every stream to and from this VM must be a chansec TLS
	// session with the key the VM's agent enrolled. Set before the VM is
	// registered and never changed.
	Secure bool
	// Owner is the host uid that started the VM. Only the owner and root may
	// stop it, read its log, forward to it or change its rules. Set before the
	// VM is registered and never changed.
	Owner int
	// EndToEnd means the helper gave this VM an end-to-end identity, so its
	// agent encrypts every VM-to-VM stream to the other agent and the router
	// carries only ciphertext. A route needs both ends to agree. Set before
	// the VM is registered and never changed.
	EndToEnd bool
	// NoAgent means the guest is an imported disk image without the Scuro
	// agent: it has no channel, no health report and no network through the
	// router. Set before the VM is registered and never changed.
	NoAgent bool
	// Login is the owner's account, for a machine whose root is its vault
	// to make on its first start; nil when there is none to give. Set
	// before the VM is registered and never changed.
	Login *proto.Login

	observedKEX  atomic.Uint32 // set only after a successful secure-channel handshake
	restartAsked atomic.Bool   // a VM asks for its restart once per boot

	dmu          sync.Mutex
	lastStream   Denial
	denials      []Denial // newest last; see note
	activity     *activity
	mu           sync.Mutex
	inspectRate  map[string]*bucket // read_only egress rate, per host
	inspectSwept time.Time          // last sweep of a full inspectRate
	bwMu         sync.Mutex
	budgets      map[string]*usage // byte budget counters ("" for the whole VM)
	shapeUp      shaper            // bandwidth to the outside
	shapeDown    shaper            // bandwidth from the outside
	caOnce       sync.Once
	ca           *inspectCA // read_only egress CA; made on first use
	caErr        error
	phOnce       sync.Once
	placeholders []string             // one per Policy.Network.Secrets entry
	key          channelkey.PublicKey // pinned at enrollment; nil until then
	ak           []byte               // TPM attestation key (TPMT_PUBLIC), pinned at enrollment
	live         atomic.Pointer[policy.Policy]
	tokens       float64
	last         time.Time
	open         int
}

// Registry maps hypervisor CIDs and names to running VMs. The daemon owns it.
type Registry interface {
	ByCID(cid uint32) (*VM, bool)
	ByName(name string) (*VM, bool)
	// Running returns all of them, in any order.
	Running() []*VM
}

// Resolver resolves names. *net.Resolver satisfies it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Router handles connect streams.
type Router struct {
	TrafficBlocked func(owner int) bool // also refuses commands and logins from this host
	// VMBlocked says that the network of one boot of a VM is blocked. Commands
	// and logins from this host go on.
	VMBlocked func(instance string) bool
	// GuestRestart starts vm again once it has powered off (a reboot asked
	// for inside the machine). nil: such requests are refused.
	GuestRestart func(vm *VM) error
	dataMu       sync.Mutex
	data         map[*dataOperation]struct{}

	// Configure before serving. Nonpositive values use bounded defaults.
	MaxConnections, MaxConnectionsPerVM int
	MaxHandshakes, MaxHandshakesPerVM   int
	MaxResponseHeaderBytes              int64
	ResponseHeaderTimeout               time.Duration // nonpositive uses bounded default
	admission                           admission
	VMs                                 Registry
	Resolver                            Resolver
	// DialTCP connects to an outside address that has already passed policy.
	// Defaults to a net.Dialer that re-checks the address before connect.
	DialTCP func(ctx context.Context, ap netip.AddrPort) (net.Conn, error)
	// DialHost connects to a service on this machine named by a policy's
	// host_services entry. Defaults to a net.Dialer that dials only loopback
	// and this host's own addresses.
	DialHost func(ctx context.Context, ap netip.AddrPort) (net.Conn, error)
	// DialPeer opens a stream to workload vm on the paired host peer, on
	// behalf of workload from here, after this host's policy allowed it. It
	// returns the other router's reply code when it refuses. nil: no peers,
	// every remote route is refused.
	//
	// With end-to-end encryption on both VMs, e2e is set and endorsement is
	// this host's signed statement of the calling VM's key; the reply carries
	// the other host's statement of the called VM's key. Both are opaque here.
	DialPeer func(ctx context.Context, peer, from, vm string, port int, e2e bool, endorsement []byte) (net.Conn, string, []byte, error)
	// EndorseVM asks this host's helper to sign a statement of the running VM
	// name's end-to-end key (an opaque blob for the helper of the host peer), and
	// CrossCert asks it to check such a blob from the paired host peer and
	// make the certificate that vouches for the remote VM's key. The router
	// holds no key that could make either, so it can only carry them. Both
	// are needed for end-to-end encryption between hosts.
	EndorseVM func(name, peer string) ([]byte, error)
	CrossCert func(peer string, endorsement []byte) ([]byte, error)
	// DialVM connects to a guest's proto.ServicePort.
	DialVM func(ctx context.Context, cid uint32) (net.Conn, error)
	// StillRunning asks the helper whether exactly this boot of a VM is still
	// running. dialVM needs the answer for a VM without a secure channel. nil:
	// not asked.
	StillRunning func(vm *VM) bool
	// ID is the router's key for secure VMs. It may be nil only if no VM is
	// Secure.
	ID  *chansec.Identity
	Log *slog.Logger
	// NoInspect turns read_only egress off for the whole host: no CA is
	// handed out and a read_only rule never matches (the connection is
	// refused). A destination that requires credential swap is also refused,
	// even with a full egress rule.
	NoInspect bool
	// Secrets holds the values credential swap puts into requests. nil: no
	// secret can be swapped, and a request that would need one is refused.
	Secrets SecretStore
	// UpstreamTLS, if set, is the base TLS config for the router's own
	// connection to an inspected server (tests set RootCAs). Verification is
	// never switched off by the router itself.
	UpstreamTLS *tls.Config

	streamsMu sync.Mutex
	streams   map[*stream]struct{} // open spliced streams, for Revalidate

	RequestTimeout time.Duration // time for the guest to send its request
	DialTimeout    time.Duration // resolve + connect
	IdleTimeout    time.Duration // close a spliced stream idle this long
	// HostIdleTimeout is IdleTimeout for what the owner of a VM opened on this host:
	// a command, a terminal, SSH or another forward. A build can print nothing for a
	// long time, and nobody may type in an open shell for hours. The end of the VM or
	// of the program on this host closes such a stream.
	HostIdleTimeout time.Duration
	MaxOpenPerVM    int // concurrent streams per VM
	MaxPerPeer      int // concurrent streams a paired host may hold open here

	peerMu   sync.Mutex
	peerOpen map[string]int       // open inbound streams per paired host
	peerSeen map[string]time.Time // last audit line per refused caller, to bound the log
}

// Defaults applied by New.
const (
	DefaultRequestTimeout        = 5 * time.Second
	DefaultResponseHeaderTimeout = time.Minute
	DefaultDialTimeout           = 10 * time.Second
	DefaultIdleTimeout           = 10 * time.Minute
	DefaultHostIdleTimeout       = 24 * time.Hour
	DefaultMaxOpenPerVM          = 256
	DefaultMaxPerPeer            = 64
)

// New returns a Router with default timeouts, the Go DNS resolver and a
// guarded TCP dialer.
func New(vms Registry, log *slog.Logger) *Router {
	return &Router{
		VMs:             vms,
		Resolver:        &net.Resolver{PreferGo: true},
		DialTCP:         guardedDial,
		DialHost:        guardedHostDial,
		Log:             log,
		RequestTimeout:  DefaultRequestTimeout,
		DialTimeout:     DefaultDialTimeout,
		IdleTimeout:     DefaultIdleTimeout,
		HostIdleTimeout: DefaultHostIdleTimeout,
		MaxOpenPerVM:    DefaultMaxOpenPerVM,
		MaxPerPeer:      DefaultMaxPerPeer,
	}
}

// acquirePeer counts one more open stream from the paired host peerName and
// reports false when it already holds its share, so one host cannot use up the
// streams of the VMs it is allowed to call.
func (r *Router) acquirePeer(peerName string) bool {
	limit := r.MaxPerPeer
	if limit <= 0 {
		limit = DefaultMaxPerPeer
	}
	r.peerMu.Lock()
	defer r.peerMu.Unlock()
	if r.peerOpen == nil {
		r.peerOpen = map[string]int{}
	}
	if r.peerOpen[peerName] >= limit {
		return false
	}
	r.peerOpen[peerName]++
	return true
}

func (r *Router) releasePeer(peerName string) {
	r.peerMu.Lock()
	defer r.peerMu.Unlock()
	if r.peerOpen[peerName] > 1 {
		r.peerOpen[peerName]--
	} else {
		delete(r.peerOpen, peerName)
	}
}

// auditRefusedRemote records, for this host's owner, that a paired host asked
// for a stream and was refused. The peer is told nothing more than the refusal,
// and a host that keeps asking gets one line per caller and target every 10
// seconds, so it cannot fill the log.
func (r *Router) auditRefusedRemote(peerName, fromVM, name string, port int, reason string) {
	key := peerName + "/" + fromVM + ">" + name + ":" + strconv.Itoa(port)
	now := time.Now()
	r.peerMu.Lock()
	if r.peerSeen == nil || len(r.peerSeen) >= 256 {
		r.peerSeen = map[string]time.Time{}
	}
	last, seen := r.peerSeen[key]
	if !seen || now.Sub(last) >= 10*time.Second {
		r.peerSeen[key] = now
		seen = false
	}
	r.peerMu.Unlock()
	if !seen {
		r.Log.Warn("remote stream refused", "audit", true, "peer", peerName, "from", fromVM, "to_vm", name, "port", port, "reason", reason)
	}
}

// guardedDial checks the address once more in the socket's Control hook,
// right before connect(2), so no code path can dial a denied address.
func guardedDial(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
	opened, _ := ctx.Value(internalKey{}).(netip.Addr)
	d := net.Dialer{Control: func(network, address string, _ syscall.RawConn) error {
		a, err := netip.ParseAddrPort(address)
		// A private address is dialed only when connect found an
		// "internal" rule for exactly this address.
		if err == nil && a.Addr().Unmap() == opened && netrules.Exceptable(opened) {
			return nil
		}
		if err != nil || netrules.AddrDenied(a.Addr()) {
			return fmt.Errorf("router: refusing to dial %s", address)
		}
		return nil
	}}
	return d.DialContext(ctx, "tcp", ap.String())
}

// guardedHostDial dials a host service. The address must be loopback or one of
// this machine's own, checked again in the Control hook; the host firewall
// still has to list the port.
func guardedHostDial(ctx context.Context, ap netip.AddrPort) (net.Conn, error) {
	d := net.Dialer{Control: func(network, address string, _ syscall.RawConn) error {
		a, err := netip.ParseAddrPort(address)
		if err != nil || !netrules.IsLocal(a.Addr()) {
			return fmt.Errorf("router: refusing to dial %s as a host service", address)
		}
		return nil
	}}
	return d.DialContext(ctx, "tcp", ap.String())
}

// connectHostService opens a stream to the local service the policy names for
// port. Policy has already been checked.
func (r *Router) connectHostService(ctx context.Context, vm *VM, port int) (net.Conn, string, Cause) {
	hs, ok := hostService(vm.Pol(), port)
	addr, aok := hostServiceAddr(hs)
	if !ok || !aok || r.DialHost == nil || !netrules.IsLocal(addr) {
		r.Log.Warn("host service refused: address is not loopback or one of this host's own", "vm", vm.Name, "port", port, "address", hs.Address)
		return nil, proto.CodeDenied, AddressNotAllowed
	}
	conn, err := r.DialHost(ctx, netip.AddrPortFrom(addr, uint16(port)))
	if err != nil {
		r.Log.Warn("host service dial failed (is it running, and is the port open: scuro firewall allow-host-port?)", "vm", vm.Name, "port", port, "err", err)
		return nil, proto.CodeConnectFailed, ConnectFailed
	}
	if h, ok := ctx.Value(crossKey{}).(*crossHolder); ok {
		h.service = addr
	}
	return conn, proto.CodeOK, Opened
}

// internalKey carries, in the dial context, the one private address a policy's
// "internal" rule opened for this connection.
type internalKey struct{}

// PeerCID extracts the hypervisor-assigned CID from an accepted connection.
type PeerCID func(net.Conn) (uint32, bool)

// Serve accepts connect streams until l is closed.
func (r *Router) Serve(l net.Listener, peer PeerCID) error { return r.serve(l, peer, false) }

// guard runs f, one guest's stream. If f panics, only that stream ends: the
// panic is logged loudly with its stack, c is closed, and every other VM keeps
// its network. Without it one parsing bug reachable from a guest would stop the
// whole daemon. It does not hide the bug, and a lock taken without a deferred
// unlock would stay held, so guest-facing code keeps to deferred unlocks.
func (r *Router) guard(c net.Conn, vm, what string, f func()) {
	defer func() {
		if e := recover(); e != nil {
			r.Log.Error("panic while handling a guest stream; the stream was dropped. This is a bug, please report it", "vm", vm, "what", what, "panic", fmt.Sprint(e), "stack", string(debug.Stack()))
			c.Close()
		}
	}()
	f()
}

// acceptContext authenticates a secure VM stream before handling it.
func (r *Router) acceptContext(ctx context.Context, c net.Conn, vm *VM, finishAuth func()) {
	ctx, done, _ := r.dataContext(ctx, c, vm, nil, bootstrapOperation)
	defer done()
	if !vm.Secure {
		finishAuth()
		r.handleContext(ctx, c, vm)
		return
	}
	key := vm.Key()
	if key == nil || r.ID == nil {
		r.oldAgentHint(c, vm)
		c.Close()
		return
	}
	tc, err := r.ID.Server(c, chansec.Exactly(key), r.RequestTimeout)
	if err != nil {
		r.Log.Warn("secure channel handshake failed", "vm", vm.Name, "err", err)
		return
	}
	vm.observedKEX.Store(uint32(tc.ConnectionState().CurveID))
	finishAuth()
	r.handleContext(ctx, tc, vm)
}

// oldAgentHint logs why a secure VM that never enrolled is talking to the
// router, which almost always means its image has an agent from before
// secure channels.
func (r *Router) oldAgentHint(c net.Conn, vm *VM) {
	c.SetReadDeadline(time.Now().Add(r.RequestTimeout))
	var b [1]byte
	if n, _ := c.Read(b[:]); n == 1 && !chansec.LooksLikeTLS(b[0]) {
		r.Log.Warn("vm sent plaintext but needs a secure channel; rebuild its image so it has the current agent, or set network.secure_channel to off_insecure", "vm", vm.Name)
		return
	}
	r.Log.Warn("vm connected before enrolling its key", "vm", vm.Name)
}

// ServeEnroll accepts key enrollment streams (proto.PortControl) until l is
// closed. The router pins the first key each secure VM presents; a different
// key later is refused, so a workload that gains root in its guest after boot
// cannot take over the VM's identity.
func (r *Router) ServeEnroll(l net.Listener, peer PeerCID) error { return r.serve(l, peer, true) }

// Enroll runs one enrollment stream for vm. It always closes c.
func (r *Router) Enroll(c net.Conn, vm *VM) {
	// Accept any key in the handshake and pin only after it completes, so
	// the pinned key is one the peer proved it holds.
	tc, err := r.ID.Server(c, chansec.AnyKey, r.RequestTimeout)
	if err != nil {
		r.Log.Warn("enroll handshake failed", "vm", vm.Name, "err", err)
		return
	}
	defer tc.Close()
	code := proto.CodeOK
	key := chansec.PeerKey(tc)
	if err := vm.EnrollIdentity(key, nil); err != nil {
		code = proto.CodeDenied
		r.Log.Warn("enroll refused", "vm", vm.Name, "err", err)
	} else {
		vm.observedKEX.Store(uint32(tc.ConnectionState().CurveID))
		r.Log.Info("vm enrolled", "vm", vm.Name)
	}
	tc.SetWriteDeadline(time.Now().Add(r.RequestTimeout))
	if proto.Write(tc, proto.TypeEnrollReply, proto.ConnectReply{Code: code}) != nil || code != proto.CodeOK {
		return
	}
	// Keep the existing guest wire protocol: TPM-enabled agents send their
	// public AK after the channel acknowledgment. An incomplete record is
	// never used to re-enroll a replacement identity after a daemon restart.
	tc.SetReadDeadline(time.Now().Add(r.RequestTimeout))
	var m proto.EnrollTPM
	if proto.Read(tc, proto.TypeEnrollTPM, &m) != nil {
		return
	}
	if len(m.AK) == 0 {
		return
	}
	if err := vm.EnrollIdentity(key, m.AK); err != nil {
		r.Log.Warn("could not save the attestation key of a VM", "vm", vm.Name, "err", err)
	}
}

// dialVM connects to target's service port and, for a secure VM, checks that
// the agent there holds the key it enrolled.
func (r *Router) dialVM(ctx context.Context, target *VM) (net.Conn, error) {
	if r.DialVM == nil {
		return nil, errors.New("vm routing unavailable")
	}
	var key channelkey.PublicKey
	if target.Secure {
		if key = target.Key(); key == nil || r.ID == nil {
			return nil, errors.New("vm has not enrolled its key yet")
		}
	}
	conn, err := r.DialVM(ctx, target.CID)
	if err != nil {
		return conn, err
	}
	if ctx.Err() != nil {
		conn.Close()
		return nil, ctx.Err()
	}
	if !r.attachDataConn(ctx, conn) {
		return nil, context.Canceled
	}
	if !target.Secure {
		// Without a key the CID is all that names the VM, and a VM that starts
		// takes the CID of one that stopped. Still running now means that it
		// held the CID during the dial.
		if r.StillRunning != nil && !r.StillRunning(target) {
			conn.Close()
			return nil, errors.New("the vm stopped during the dial")
		}
		return conn, nil
	}
	timeout := r.DialTimeout
	if dl, ok := ctx.Deadline(); ok {
		timeout = time.Until(dl)
	}
	stopHandshake := context.AfterFunc(ctx, func() { conn.Close() })
	defer stopHandshake()
	tc, err := r.ID.Client(conn, chansec.Exactly(key), timeout)
	if err != nil {
		return nil, err
	}
	target.observedKEX.Store(uint32(tc.ConnectionState().CurveID))
	return tc, nil
}

// serveRestart takes a guest's request to be started again after it powers
// off. Each boot may ask once; the restart is the same as `scuro restart`.
func (r *Router) serveRestart(c net.Conn, vm *VM, req proto.ConnectRequest) {
	refuse := func(code, why string) { r.replyCross(c, vm, req, code, RestartRefused, why, nil) }
	switch {
	case req.Host != "" || req.VM != "" || req.Port != 0 || req.CA:
		refuse(proto.CodeBadRequest, "Malformed restart request")
	case r.GuestRestart == nil || vm.NoAgent:
		refuse(proto.CodeDenied, "This host does not restart VMs from inside")
	case !vm.restartAsked.CompareAndSwap(false, true):
		refuse(proto.CodeDenied, "A restart was already asked for in this boot")
	default:
		if err := r.GuestRestart(vm); err != nil {
			refuse(proto.CodeDenied, sentence(err.Error()))
			return
		}
		r.Log.Info("restart asked for from inside the VM", "vm", vm.Name)
		r.reply(c, vm, req, proto.CodeOK, Opened)
	}
}

func (r *Router) handleContext(parent context.Context, c net.Conn, vm *VM) {
	defer c.Close()

	if !vm.acquire(r.MaxOpenPerVM) {
		r.reply(c, vm, proto.ConnectRequest{}, proto.CodeRateLimited, TooManyStreams)
		return
	}
	defer vm.release()

	c.SetDeadline(time.Now().Add(r.RequestTimeout))
	var req proto.ConnectRequest
	if err := proto.Read(c, proto.TypeConnectRequest, &req); err != nil {
		r.Log.Warn("bad connect request", "vm", vm.Name, "err", err)
		r.reply(c, vm, req, proto.CodeBadRequest, Malformed)
		return
	}
	c.SetDeadline(time.Time{})

	if !vm.allowRate() {
		r.reply(c, vm, req, proto.CodeRateLimited, RateLimited)
		return
	}
	if req.CA {
		r.serveCA(c, vm, req)
		return
	}
	if req.Restart {
		r.serveRestart(c, vm, req)
		return
	}

	if r.blocked(vm, workloadOperation) {
		r.reply(c, vm, req, proto.CodeDenied, NetworkingBlocked)
		return
	}
	parent, done, allowed := r.dataContext(parent, c, vm, nil, workloadOperation)
	defer done()
	if !allowed {
		return
	}

	if req.VM == "" && vm.budgetSpent() {
		cause := BudgetUsed
		if vm.BudgetUncertain() {
			cause = BudgetUnknown
		}
		r.reply(c, vm, req, proto.CodeRateLimited, cause)
		return
	}

	var cross crossHolder
	ctx, cancel := context.WithTimeout(context.WithValue(parent, crossKey{}, &cross), r.DialTimeout)
	out, code, cause := r.connect(ctx, vm, req)
	cancel()
	if code != proto.CodeOK {
		r.reply(c, vm, req, code, cause)
		return
	}
	defer out.Close()
	if !r.attachDataConn(parent, out) {
		return
	}
	// Listener shutdown must also interrupt an upstream handshake/read, not
	// merely close the guest side while the worker retains its permit.
	stopClose := context.AfterFunc(parent, func() { out.Close() })
	defer stopClose()
	st := &stream{from: vm, port: req.Port, service: cross.service, close: func() { c.Close(); out.Close() }}
	if req.VM != "" {
		if rvm, rpeer, ok := policy.SplitRemoteName(req.VM); ok {
			st.rpeer, st.rvm = rpeer, rvm
		} else {
			st.to, _ = r.VMs.ByName(req.VM)
		}
	} else if a, err := netip.ParseAddr(req.Host); err == nil {
		st.addr = a
	} else {
		st.host = normalizeHost(req.Host)
		st.inspect = needsInspection(vm, st.host, req.Port)
	}
	if st.to == nil && st.rpeer == "" {
		// Traffic to outside hosts is rate-limited and counted; VM-to-VM
		// traffic is not.
		c = vm.meter(parent, c, ruleKey(vm.Pol(), st.host, st.addr, req.Port))
		defer c.Close()
	}
	r.track(st)
	defer r.untrack(st)
	// The policy may have been replaced between the decision and track;
	// checking again here leaves no window Revalidate cannot see.
	if !st.allowedNow() {
		r.reply(c, vm, req, proto.CodeDenied, st.refusedNow())
		return
	}
	if st.inspect && r.NoInspect {
		r.reply(c, vm, req, proto.CodeDenied, InspectionOff)
		return
	}
	if err := r.replyCross(c, vm, req, proto.CodeOK, Opened, "", cross.cert); err != nil {
		return
	}
	if !st.inspect { // inspect notes it once its TLS sessions work
		vm.note(connTarget(req), proto.CodeOK, Opened, "")
	}
	if st.rpeer != "" {
		r.Log.Info("remote stream", "audit", true, "direction", "out", "peer", st.rpeer, "from", vm.Name, "to_vm", st.rvm, "port", req.Port)
	}
	if st.inspect {
		r.inspect(c, out, vm, st)
		return
	}
	splice(c, out, r.IdleTimeout, r.IdleTimeout)
}

// crossKey carries a crossHolder in the context of a connect, so that connect
// can hand back what it learned about the destination.
type crossKey struct{}

type crossHolder struct {
	cert    []byte     // for the reply: the certificate for a VM on a paired host
	service netip.Addr // the address of the host service that was dialed
}

func (r *Router) reply(c net.Conn, vm *VM, req proto.ConnectRequest, code string, cause Cause) error {
	return r.replyCross(c, vm, req, code, cause, "", nil)
}

// replyCross answers a connect request. why, when set, is the reason for the
// operator in place of the text of cause. A stream that opens is not noted
// here, because an inspected one can still fail.
func (r *Router) replyCross(c net.Conn, vm *VM, req proto.ConnectRequest, code string, cause Cause, why string, cross []byte) error {
	level := slog.LevelInfo
	if code != proto.CodeOK {
		level = slog.LevelWarn
	}
	attrs := []any{"vm", vm.Name, "host", req.Host, "to_vm", req.VM, "port", req.Port, "code", code}
	if code != proto.CodeOK {
		attrs = append(attrs, "cause", string(cause))
		if why != "" {
			attrs = append(attrs, "msg", why)
		}
		vm.note(connTarget(req), code, cause, why)
	}
	r.Log.Log(context.Background(), level, "connect", attrs...)
	c.SetWriteDeadline(time.Now().Add(r.RequestTimeout))
	defer c.SetWriteDeadline(time.Time{})
	// The guest gets the code and nothing else. Why a connection was refused
	// is a fact about the host's settings and the shape of the policy, so it
	// stays in the host log and in the VM's denial list (scuro info).
	return proto.Write(c, proto.TypeConnectReply, proto.ConnectReply{Code: code, Cross: cross})
}

// connect applies policy and dials. The cause it returns is for the operator.
// The guest only ever sees the code (see replyCross).
func (r *Router) connect(ctx context.Context, vm *VM, req proto.ConnectRequest) (net.Conn, string, Cause) {
	if req.Port < 1 || req.Port > 65535 || (req.Host == "") == (req.VM == "") {
		return nil, proto.CodeBadRequest, Malformed
	}
	if req.VM != "" {
		return r.connectVM(ctx, vm, req)
	}
	if _, bad := netrules.DeniedPorts[req.Port]; bad {
		return nil, proto.CodeDenied, PortBlocked
	}

	var addrs []netip.Addr
	if a, err := netip.ParseAddr(req.Host); err == nil {
		if !allowAddr(vm.Pol(), a, req.Port) {
			return nil, proto.CodeDenied, AddressNotAllowed
		}
		addrs = []netip.Addr{a.Unmap()}
		if netrules.AddrDenied(a) { // let through by an "internal" rule
			ctx = context.WithValue(ctx, internalKey{}, a.Unmap())
		}
	} else {
		host := normalizeHost(req.Host)
		p := vm.Pol()
		if host == "" || hostAccess(p, host, req.Port) == "" {
			return nil, proto.CodeDenied, hostRefused(p, host, req.Port)
		}
		if needsInspection(vm, host, req.Port) && r.NoInspect {
			r.Log.Warn("refused: this destination needs inspection (a read_only rule or a credential swap) and it is off on this host (-no-inspect)", "vm", vm.Name, "host", host)
			return nil, proto.CodeDenied, InspectionOff
		}
		if host == policy.HostDomain {
			return r.connectHostService(ctx, vm, req.Port)
		}
		res, err := r.Resolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(res) == 0 {
			r.Log.Warn("resolve failed", "vm", vm.Name, "host", host, "err", err)
			return nil, proto.CodeResolveFailed, NameNotFound
		}
		// If any answer is a denied address, refuse the whole name: a
		// public name that also points inside is a rebinding attempt or a
		// misconfiguration, and either way not something to half-trust.
		for _, a := range res {
			if netrules.AddrDenied(a) {
				r.Log.Warn("name resolves to denied address", "vm", vm.Name, "host", host, "addr", a)
				return nil, proto.CodeDenied, ResolvesToBlockedAddress
			}
			addrs = append(addrs, a.Unmap())
		}
	}

	// Share the time left among the addresses still to try, so one dead
	// route (say, broken IPv6) cannot use up the whole budget before the
	// next address gets a chance.
	var lastErr error
	for i, a := range addrs {
		actx, cancel := ctx, context.CancelFunc(func() {})
		if dl, ok := ctx.Deadline(); ok {
			actx, cancel = context.WithTimeout(ctx, time.Until(dl)/time.Duration(len(addrs)-i))
		}
		conn, err := r.DialTCP(actx, netip.AddrPortFrom(a, uint16(req.Port)))
		cancel()
		if err == nil {
			return conn, proto.CodeOK, Opened
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	r.Log.Warn("dial failed", "vm", vm.Name, "host", req.Host, "port", req.Port, "err", lastErr)
	return nil, proto.CodeConnectFailed, ConnectFailed
}

// ServeHostInstance forwards a connection to the specified VM instance if its
// policy permits host access. It reports the outcome before sending stream data.
// login marks an SSH login by scuro ssh, which the block of one VM leaves open.
func (r *Router) ServeHostInstance(c net.Conn, name, expected string, port int, probe, login bool, reply func(code string) error) {
	kind := workloadOperation
	if login {
		kind = managementOperation
	}
	target, ok := r.VMs.ByName(name)
	if !ok || (expected != "" && expected != target.Instance) || r.blocked(target, kind) {
		reply(proto.CodeDenied)
		return
	}
	parent, done, allowed := r.dataContext(context.Background(), c, nil, target, kind)
	defer done()
	if !allowed {
		reply(proto.CodeDenied)
		return
	}
	code, out, target := r.dialFromHostTarget(parent, target, port, probe)
	level := slog.LevelInfo
	if code != proto.CodeOK {
		level = slog.LevelWarn
	}
	r.Log.Log(context.Background(), level, "forward", "to_vm", name, "port", port, "code", code)
	if code != proto.CodeOK {
		reply(code)
		return
	}
	defer target.release()
	defer out.Close()
	if !r.attachDataConn(parent, out) {
		return
	}
	stopClose := context.AfterFunc(parent, func() { out.Close() })
	defer stopClose()
	st := &stream{to: target, port: port, close: func() { c.Close(); out.Close() }}
	r.track(st)
	defer r.untrack(st)
	if !st.allowedNow() {
		reply(proto.CodeDenied)
		return
	}
	if reply(code) != nil || probe {
		return
	}
	splice(c, out, r.HostIdleTimeout, r.IdleTimeout)
}

func (r *Router) dialFromHostTarget(parent context.Context, target *VM, port int, probe bool) (string, net.Conn, *VM) {
	if port < 1 || port > 65535 {
		return proto.CodeBadRequest, nil, nil
	}
	if target == nil || !allowHostForward(target.Pol(), port) || !r.bindDataTarget(parent, target) {
		return proto.CodeDenied, nil, nil
	}
	if !target.acquire(r.MaxOpenPerVM) {
		return proto.CodeRateLimited, nil, nil
	}
	ctx, cancel := context.WithTimeout(parent, r.DialTimeout)
	defer cancel()
	conn, err := r.dialVM(ctx, target)
	if err != nil {
		target.release()
		r.Log.Warn("vm dial failed", "to", target.Name, "err", err)
		return proto.CodeConnectFailed, nil, nil
	}
	if probe {
		if code := probeGuestPort(ctx, conn, port); code != proto.CodeOK {
			conn.Close()
			target.release()
			return code, nil, nil
		}
		return proto.CodeOK, conn, target
	}
	if err := writeInboundHeader(ctx, conn, policy.PeerHost, port); err != nil {
		target.release()
		return proto.CodeConnectFailed, nil, nil
	}
	return proto.CodeOK, conn, target
}

func probeGuestPort(ctx context.Context, conn net.Conn, port int) string {
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	header := proto.InboundHeader{From: policy.PeerHost, ProbePort: port}
	if err := proto.Write(conn, proto.TypeInboundHeader, header); err != nil {
		return proto.CodeConnectFailed
	}
	var reply proto.ConnectReply
	if proto.Read(conn, proto.TypeProbeReply, &reply) != nil {
		return proto.CodeUnconfirmed
	}
	switch reply.Code {
	case proto.CodeOK, proto.CodeServiceUnavailable:
		return reply.Code
	default:
		return proto.CodeUnconfirmed
	}
}

// writeInboundHeader tells the target VM who is calling and on which port. It
// is bounded by ctx; on failure the connection is closed.
func writeInboundHeader(ctx context.Context, conn net.Conn, from string, port int) error {
	return writeInboundHeaderCross(ctx, conn, from, port, nil)
}

// writeInboundHeaderCross is writeInboundHeader for a caller on a paired host:
// cross is the certificate that vouches for its key.
func writeInboundHeaderCross(ctx context.Context, conn net.Conn, from string, port int, cross []byte) error {
	stopWrite := context.AfterFunc(ctx, func() { conn.Close() })
	defer stopWrite()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetWriteDeadline(dl)
	}
	if err := proto.Write(conn, proto.TypeInboundHeader, proto.InboundHeader{From: from, Port: port, Cross: cross}); err != nil {
		conn.Close()
		return err
	}
	conn.SetWriteDeadline(time.Time{})
	return nil
}

func (r *Router) connectVM(ctx context.Context, vm *VM, req proto.ConnectRequest) (net.Conn, string, Cause) {
	if strings.Contains(req.VM, ".") {
		return r.connectRemote(ctx, vm, req)
	}
	target, ok := r.VMs.ByName(req.VM)
	if !ok || target == vm || !allowRoute(vm.Pol(), target.Pol(), req.Port) {
		// Same answer whether or not the VM exists, so a guest can't probe
		// which workloads are running.
		return nil, proto.CodeDenied, RouteNotAllowed
	}
	if !r.bindDataTarget(ctx, target) {
		return nil, proto.CodeDenied, NetworkingBlocked
	}
	if vm.EndToEnd != target.EndToEnd {
		// The end-to-end side would refuse the other anyway; saying so here
		// gives a clear reason instead of a failed handshake. The guest
		// only learns that the route is allowed but cannot work.
		r.Log.Warn("route needs end-to-end encryption on both VMs; set network.end_to_end the same in both policies (or rebuild the image)",
			"vm", vm.Name, "vm_end_to_end", vm.EndToEnd, "to", target.Name, "to_end_to_end", target.EndToEnd)
		return nil, proto.CodeDenied, RouteNeedsEndToEnd
	}
	conn, err := r.dialVM(ctx, target)
	if err != nil {
		r.Log.Warn("vm dial failed", "vm", vm.Name, "to", target.Name, "err", err)
		return nil, proto.CodeConnectFailed, ConnectFailed
	}
	if err := writeInboundHeader(ctx, conn, vm.Name, req.Port); err != nil {
		return nil, proto.CodeConnectFailed, ConnectFailed
	}
	return conn, proto.CodeOK, Opened
}

// connectRemote opens a stream to a VM on a paired host, asked for as
// NAME.PEER.scuro. Both hosts decide: this one by the caller's remote rule,
// the other by the target's listen rule. The link between the routers is
// mutual TLS. With end-to-end encryption on both VMs, the two helpers also
// vouch for each VM's key to the other host (an endorsement from one, a
// certificate from the other), so the agents run their own session through
// both routers; with it off on both (off_insecure) the routers see the stream.
func (r *Router) connectRemote(ctx context.Context, vm *VM, req proto.ConnectRequest) (net.Conn, string, Cause) {
	rvm, rpeer, ok := policy.SplitRemoteName(req.VM)
	// The same answer whether or not the peer or VM exists.
	if !ok || !allowRemote(vm.Pol(), rpeer, rvm, req.Port) {
		return nil, proto.CodeDenied, RemoteRouteNotAllowed
	}
	if r.DialPeer == nil {
		r.Log.Warn("remote route refused: peers are not enabled on this host (scuro daemon -peers DIR)", "vm", vm.Name, "peer", rpeer)
		return nil, proto.CodeDenied, PeeringOff
	}
	var endorsement []byte
	if vm.EndToEnd {
		if r.EndorseVM == nil || r.CrossCert == nil {
			r.Log.Warn("remote route refused: this VM has end-to-end encryption on and the helper cannot sign its key for a paired host", "vm", vm.Name, "peer", rpeer)
			return nil, proto.CodeDenied, PeerEndorsementMissing
		}
		var err error
		if endorsement, err = r.EndorseVM(vm.Name, rpeer); err != nil {
			r.Log.Warn("remote route failed: the helper would not endorse this VM", "vm", vm.Name, "peer", rpeer, "err", err)
			return nil, proto.CodeConnectFailed, PeerEndorsementFailed
		}
	}
	conn, code, theirs, err := r.DialPeer(ctx, rpeer, vm.Name, rvm, req.Port, vm.EndToEnd, endorsement)
	if err != nil {
		r.Log.Warn("remote route failed", "vm", vm.Name, "peer", rpeer, "to", rvm, "code", code, "err", err)
		if code == proto.CodeDenied {
			return nil, proto.CodeDenied, PeerRefused
		}
		return nil, proto.CodeConnectFailed, PeerFailed
	}
	if vm.EndToEnd {
		cross, err := r.CrossCert(rpeer, theirs)
		if err != nil {
			conn.Close()
			r.Log.Warn("remote route failed: the helper did not accept the key of the other VM", "vm", vm.Name, "peer", rpeer, "to", rvm, "err", err)
			return nil, proto.CodeConnectFailed, PeerNotVerified
		}
		if h, ok := ctx.Value(crossKey{}).(*crossHolder); ok {
			h.cert = cross
		}
	}
	return conn, proto.CodeOK, Opened
}

// ServePeerStream joins a stream that a paired host's router opened, on
// behalf of its workload fromVM, to a port of the local workload name, if
// that workload's policy lists the caller as PEER/NAME. reply reports the
// outcome before any stream data. It does not close c.
func (r *Router) ServePeerStream(c net.Conn, peerName, fromVM, name string, port int, e2e bool, endorsement []byte, reply func(code string, endorsement []byte) error) {
	deny := func() { reply(proto.CodeDenied, nil) }
	target, ok := r.VMs.ByName(name)
	// One answer for a missing VM and a refused route, so a peer cannot probe
	// which workloads are running.
	if !ok || port < 1 || port > 65535 || !allowRemoteIn(target.Pol(), peerName, fromVM, port) ||
		r.blocked(target, workloadOperation) {
		r.auditRefusedRemote(peerName, fromVM, name, port, "not allowed by policy")
		deny()
		return
	}
	if target.EndToEnd != e2e {
		// The same rule as on one host: both VMs have end-to-end encryption or
		// neither does, so no stream is half protected.
		r.Log.Warn("remote route needs end-to-end encryption on both VMs; set network.end_to_end the same in both policies",
			"vm", name, "peer", peerName, "from", fromVM, "vm_end_to_end", target.EndToEnd, "from_end_to_end", e2e)
		deny()
		return
	}
	if !r.acquirePeer(peerName) {
		r.auditRefusedRemote(peerName, fromVM, name, port, "too many open streams from this host")
		reply(proto.CodeRateLimited, nil)
		return
	}
	defer r.releasePeer(peerName)
	if !target.acquire(r.MaxOpenPerVM) {
		reply(proto.CodeRateLimited, nil)
		return
	}
	defer target.release()
	var mine, cross []byte
	if target.EndToEnd {
		if r.EndorseVM == nil || r.CrossCert == nil || len(endorsement) == 0 {
			r.Log.Warn("remote route refused: no signature to check, or the helper cannot sign keys of VMs", "vm", name, "peer", peerName, "from", fromVM)
			deny()
			return
		}
		var err error
		if mine, err = r.EndorseVM(target.Name, peerName); err == nil {
			cross, err = r.CrossCert(peerName, endorsement)
		}
		if err != nil {
			r.Log.Warn("remote route refused: the helper did not sign the key", "vm", name, "peer", peerName, "from", fromVM, "err", err)
			deny()
			return
		}
	}
	parent, done, allowed := r.dataContext(context.Background(), c, nil, target, workloadOperation)
	defer done()
	if !allowed {
		return
	}
	if !r.bindDataTarget(parent, target) {
		deny()
		return
	}
	ctx, cancel := context.WithTimeout(parent, r.DialTimeout)
	out, err := r.dialVM(ctx, target)
	if err == nil {
		err = writeInboundHeaderCross(ctx, out, fromVM+"."+peerName, port, cross)
	}
	cancel()
	if err != nil {
		if out != nil {
			out.Close()
		}
		r.Log.Warn("remote stream: vm dial failed", "vm", name, "peer", peerName, "err", err)
		reply(proto.CodeConnectFailed, nil)
		return
	}
	defer out.Close()
	if !r.attachDataConn(parent, out) {
		return
	}
	stopClose := context.AfterFunc(parent, func() { out.Close() })
	defer stopClose()
	st := &stream{to: target, port: port, rpeer: peerName, rfrom: fromVM, close: func() { c.Close(); out.Close() }}
	r.track(st)
	defer r.untrack(st)
	level := slog.LevelInfo
	if !st.allowedNow() {
		deny()
		return
	}
	r.Log.Log(context.Background(), level, "remote stream", "audit", true, "direction", "in", "peer", peerName, "from", fromVM, "to_vm", name, "port", port)
	if reply(proto.CodeOK, mine) != nil {
		return
	}
	splice(c, out, r.IdleTimeout, r.IdleTimeout)
}
