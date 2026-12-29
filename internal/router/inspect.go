package router

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"scuro/internal/httphead"
	"scuro/internal/policy"
	"scuro/internal/proto"
	"scuro/internal/scrub"
)

// Limits for read_only egress. The point of the header cap and the URL cap is
// the same as the rate cap in the policy: a GET can still carry a few bytes
// out in its URL, query string, headers and cookies, so bound how many.
const (
	maxRequestHead  = 32 << 10 // request line + headers, bytes
	maxRequestURI   = 4 << 10
	maxInspectHosts = 4096 // per-VM rate buckets kept
	// inspectSweepEvery is the shortest time between two sweeps of a full
	// table, so that new host names cannot buy a full scan per request.
	inspectSweepEvery = time.Second
)

// requestHeadTimeout is how long the head of one request may take from its
// first byte. Tests shorten it.
var requestHeadTimeout = time.Minute

// ReadOnlyMethods are the only methods a read_only rule lets through.
var readOnlyMethods = map[string]bool{http.MethodGet: true, http.MethodHead: true, http.MethodOptions: true}

// serveCA answers a guest's request for its inspection CA certificate.
func (r *Router) serveCA(c net.Conn, vm *VM, req proto.ConnectRequest) {
	rep := proto.CAReply{Code: proto.CodeOK}
	switch {
	case req.Host != "" || req.VM != "" || req.Port != 0:
		rep.Code = proto.CodeBadRequest
	case r.NoInspect:
		rep.Code = proto.CodeDenied
	default:
		ca, err := vm.InspectCA()
		if err != nil {
			r.Log.Error("inspection CA", "vm", vm.Name, "err", err)
			rep.Code = proto.CodeConnectFailed
		} else {
			rep.PEM = string(ca.pem)
			env, swaps, err := r.GuestSecrets(vm)
			if err != nil {
				r.Log.Error("guest secrets", "vm", vm.Name, "err", err)
				rep.Code = proto.CodeDenied
			} else {
				rep.Env, rep.Swaps = env, swaps
				for _, s := range vm.Policy.Network.Secrets {
					if req.NamePlaceholders && !s.Verify {
						rep.Placeholders = append(rep.Placeholders, s.Env)
					}
				}
				for _, lp := range vm.Policy.Network.LocalPorts {
					rep.Ports = append(rep.Ports, proto.LocalPort{Local: lp.Local, VM: lp.To, Port: lp.Port})
				}
				rep.Login = vm.Login
			}
		}
	}
	r.Log.Info("inspection CA requested", "vm", vm.Name, "code", rep.Code)
	c.SetWriteDeadline(time.Now().Add(r.RequestTimeout))
	proto.Write(c, proto.TypeCAReply, rep)
}

// deadlineConn pushes the deadline out before every read and write, so a
// stream is cut only when idle, however long a download runs.
type deadlineConn struct {
	net.Conn
	idle time.Duration
	// until, when set, is the latest end of a read however much arrives. Only
	// the goroutine that reads may change it.
	until     time.Time
	lastUntil time.Time
	lastRead  time.Time
	lastWrite time.Time
}

func (d *deadlineConn) Read(b []byte) (int, error) {
	now := time.Now()
	refresh := deadlineRefresh(d.idle)
	if !d.until.IsZero() || !d.until.Equal(d.lastUntil) || d.lastRead.IsZero() || now.Sub(d.lastRead) >= refresh {
		end := now.Add(d.idle)
		if !d.until.IsZero() && d.until.Before(end) {
			end = d.until
		}
		d.Conn.SetReadDeadline(end)
		d.lastRead = now
		d.lastUntil = d.until
	}
	return d.Conn.Read(b)
}

func (d *deadlineConn) Write(b []byte) (int, error) {
	now := time.Now()
	if d.lastWrite.IsZero() || now.Sub(d.lastWrite) >= deadlineRefresh(d.idle) {
		d.Conn.SetWriteDeadline(now.Add(d.idle))
		d.lastWrite = now
	}
	return d.Conn.Write(b)
}

// peekConn reads through a bufio.Reader that has already peeked.
type peekConn struct {
	net.Conn
	r *bufio.Reader
}

func (p *peekConn) Read(b []byte) (int, error) { return p.r.Read(b) }

// inspect serves one guest stream that policy allows read-only. The guest
// speaks TLS (its first byte says so) to a certificate the VM's inspection CA
// signed for host, or plain HTTP. The router makes its own connection to the
// real server over out, verifying the server's certificate fully, and
// forwards only requests that pass checkReadOnly. It always returns with both
// connections done with.
func (r *Router) inspect(c, out net.Conn, vm *VM, st *stream) {
	host, port := st.host, st.port
	log := r.Log.With("vm", vm.Name, "host", host, "port", port)
	idle := r.IdleTimeout
	br := bufio.NewReaderSize(c, 4096)
	c.SetReadDeadline(time.Now().Add(r.RequestTimeout))
	first, err := br.Peek(1)
	c.SetReadDeadline(time.Time{})
	if err != nil {
		return
	}
	upstream := &httphead.Conn{Conn: out, Idle: idle}
	from := &deadlineConn{Conn: &peekConn{Conn: c, r: br}, idle: idle}
	var guest, up net.Conn = from, upstream
	secure := first[0] == 0x16 // TLS handshake record
	// A guest must not choose plaintext transport for a host-held internet
	// credential. Refuse before looking up or substituting any real value.
	// Explicit host services are local capabilities and may use plain HTTP.
	if !secure && host != policy.HostDomain && len(secretsFor(vm.Policy, host)) > 0 {
		vm.noteRequest(host, port, CredentialRefused, "Credential swap requires TLS to internet destinations")
		log.Warn("credential swap: plaintext internet request refused", "audit", true)
		refuse(guest, http.StatusForbidden, "credential swap requires TLS to internet destinations")
		return
	}
	if secure {
		ca, err := vm.InspectCA()
		if err != nil {
			log.Error("inspection CA", "err", err)
			return
		}
		// Upstream first: the guest never completes a handshake for a
		// server this host could not verify.
		ucfg := &tls.Config{}
		if r.UpstreamTLS != nil {
			ucfg = r.UpstreamTLS.Clone()
		}
		ucfg.ServerName = host
		ucfg.MinVersion = tls.VersionTLS12
		ucfg.NextProtos = []string{"http/1.1"}
		ut := tls.Client(upstream, ucfg)
		hctx, cancel := context.WithTimeout(context.Background(), r.DialTimeout)
		err = ut.HandshakeContext(hctx)
		cancel()
		if err != nil {
			log.Warn("read-only egress: upstream TLS failed; refusing", "err", err)
			r.noteTLSFailure(vm, st, SiteTLSFailed, err)
			return
		}
		up = ut
		gcfg := &tls.Config{
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
			GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
				if normalizeHost(h.ServerName) != host {
					return nil, fmt.Errorf("TLS server name %q is not the host the connection was allowed to (%s)", h.ServerName, host)
				}
				return ca.leaf(host)
			},
		}
		gt := tls.Server(guest, gcfg)
		hctx, cancel = context.WithTimeout(context.Background(), r.DialTimeout)
		err = gt.HandshakeContext(hctx)
		cancel()
		if err != nil {
			log.Warn("read-only egress: guest TLS failed (does the client trust the VM's inspection CA?)", "err", err)
			r.noteTLSFailure(vm, st, GuestTLSFailed, err)
			return
		}
		guest = gt
		// End the guest's TLS stream with close_notify before the caller
		// closes the connection under it. Without it, a client that
		// reads on (APT after a response with Connection: close, say)
		// sees a cut stream, "unexpected eof", where the server only
		// closed a connection it was done with.
		defer func() {
			gt.SetWriteDeadline(time.Now().Add(5 * time.Second))
			gt.CloseWrite()
		}()
	}
	vm.note(connTarget(proto.ConnectRequest{Host: host, Port: port}), proto.CodeOK, Opened, "")

	lim := &httphead.Limit{R: guest}
	gbr := bufio.NewReaderSize(lim, 4096)
	input := &httphead.Input{Source: up}
	ubr := bufio.NewReaderSize(input, 32<<10)
	var sent []scrub.Swap // every real value this connection has carried
	for {
		lim.N = maxRequestHead
		// The stream may stay idle between two requests, but a request that
		// has begun must bring its head within the limit.
		if _, err := gbr.Peek(1); err != nil {
			return
		}
		from.until = time.Now().Add(requestHeadTimeout)
		req, err := http.ReadRequest(gbr)
		from.until = time.Time{}
		if err != nil {
			if !errors.Is(err, io.EOF) && !isTimeout(err) {
				switch {
				case lim.N <= 0:
					vm.noteRequest(host, port, RequestNotAllowed, "Request line and headers are too long")
				case !errors.Is(err, io.ErrUnexpectedEOF) && !closedHere(err):
					vm.noteRequest(host, port, RequestNotAllowed, "Malformed HTTP request")
				}
				log.Warn("read-only egress: bad request", "err", err)
				refuse(guest, http.StatusBadRequest, "malformed request")
			}
			return
		}
		// The cap is for the head only. A body (a chat request with a long
		// context is hundreds of KiB) streams through without it; read_only
		// rules refuse bodies altogether.
		lim.N = 1 << 62
		access := hostAccess(vm.Pol(), host, port)
		if access == "" {
			vm.noteRequest(host, port, PolicyChanged, "")
			log.Warn("egress: refused: policy no longer allows this destination", "audit", true, "uri", clip(req.RequestURI))
			refuse(guest, http.StatusForbidden, "egress: policy no longer allows this destination")
			return
		}
		readOnly := access == policy.AccessReadOnly
		reason, cause := "", RequestNotAllowed
		if readOnly {
			reason = checkReadOnly(req, host, port)
			if !readOnlyMethods[req.Method] {
				cause = MethodNotAllowed
			}
		} else {
			// A full rule inspected only to swap a credential: any method,
			// but no protocol the router could not follow.
			reason = checkRequest(req, host, port)
			if checkReadOnly(req, host, port) != "" {
				// Set before the policy is read again: either this sees a new
				// policy, or Revalidate sees the request and cuts the stream.
				st.writing.Store(true)
				if reason == "" && hostAccess(vm.Pol(), host, port) != policy.AccessFull {
					reason, cause = "the policy changed while the request arrived", PolicyChanged
				}
			}
			req.Header.Del("Expect") // the body follows at once; curl waits a second
		}
		if reason != "" {
			vm.noteRequest(host, port, cause, sentence(reason))
			log.Warn("egress: refused", "audit", true, "method", req.Method, "uri", clip(req.RequestURI), "reason", reason, "read_only", readOnly)
			refuse(guest, http.StatusForbidden, "egress: "+reason)
			return
		}
		if host == policy.HostDomain {
			// The server gets the address it actually listens on.
			if hs, ok := hostService(vm.Pol(), port); ok {
				if a, ok := hostServiceAddr(hs); ok {
					req.Host = net.JoinHostPort(a.String(), strconv.Itoa(port))
				}
			}
			// One request per connection to the host service. Servers close
			// idle keep-alive connections without warning (LM Studio does), and
			// a stale connection fails the next write; a fresh one cannot, and
			// a loopback connect is cheap. The client reconnects by itself.
			req.Close = true
		}
		if !vm.allowInspect(host, r.inspectRPM(vm)) {
			vm.noteRequest(host, port, RequestLimit, "")
			log.Warn("read-only egress: refused: request rate exceeded", "audit", true, "uri", clip(req.RequestURI))
			refuse(guest, http.StatusTooManyRequests, "read-only egress: too many requests to this host")
			return
		}
		reason, swaps := r.swapCredentials(vm, host, req, log)
		if reason != "" {
			vm.noteRequest(host, port, CredentialRefused, "Credential swap: "+reason)
			log.Warn("credential swap: refused", "audit", true, "method", req.Method, "uri", clip(req.RequestURI), "reason", reason)
			refuse(guest, http.StatusForbidden, "credential swap: "+reason)
			return
		}
		log.Info("inspected egress", "method", req.Method, "uri", clip(req.RequestURI), "tls", secure, "read_only", readOnly)
		req.Header.Del("Proxy-Connection")
		req.Header.Del("Proxy-Authorization")
		// The server can answer a later request with the value of an earlier
		// one, so the connection remembers them all.
		for _, s := range swaps {
			if !slices.Contains(sent, s) {
				sent = append(sent, s)
			}
		}
		if len(sent) > 0 || len(secretsFor(vm.Policy, host)) > 0 {
			// A compressed response cannot be scrubbed, so ask for plain text.
			req.Header.Set("Accept-Encoding", "identity")
		}
		if err := req.Write(up); err != nil {
			log.Warn("read-only egress: upstream write failed", "err", err)
			refuse(guest, http.StatusBadGateway, "upstream write failed")
			return
		}
		headTimeout := r.ResponseHeaderTimeout
		if headTimeout <= 0 {
			headTimeout = DefaultResponseHeaderTimeout
		}
		upstream.HeadDeadline = time.Now().Add(headTimeout)
		resp, err := httphead.ReadResponse(ubr, input, req, r.MaxResponseHeaderBytes)
		upstream.HeadDeadline = time.Time{}
		if err != nil {
			log.Warn("read-only egress: invalid, oversized or timed-out upstream response head")
			refuse(guest, http.StatusBadGateway, "upstream read failed")
			return
		}
		if resp.StatusCode == http.StatusSwitchingProtocols {
			resp.Body.Close()
			log.Warn("read-only egress: upstream tried to switch protocols; refused")
			refuse(guest, http.StatusBadGateway, "read-only egress: protocol switch refused")
			return
		}
		if values := append(slices.Clone(sent), r.unsentSecrets(vm, host)...); len(values) > 0 {
			if reason := scrub.Response(resp, values, func(where, name string) {
				log.Warn("credential swap: the server sent a secret in "+where+"; removed", "audit", true, "secret", name)
			}); reason != "" {
				resp.Body.Close()
				log.Warn("credential swap: response refused", "audit", true, "reason", reason)
				refuse(guest, http.StatusBadGateway, "credential swap: "+reason)
				return
			}
		}
		werr := resp.Write(guest)
		resp.Body.Close()
		st.writing.Store(false)
		if werr != nil || resp.Close || req.Close {
			return
		}
	}
}

// noteTLSFailure notes that one of the two TLS sessions of an inspected stream
// did not start. A stream that this router closed itself is left out: the
// policy or the host controls ended it, not TLS.
func (r *Router) noteTLSFailure(vm *VM, st *stream, cause Cause, err error) {
	if closedHere(err) {
		return
	}
	vm.note(connTarget(proto.ConnectRequest{Host: st.host, Port: st.port}), proto.CodeConnectFailed, cause, "")
}

// closedHere reports that err comes from a connection that this side closed.
func closedHere(err error) bool {
	return errors.Is(err, net.ErrClosed)
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func clip(s string) string {
	if len(s) > 256 {
		return s[:256] + "..."
	}
	return s
}

// refuse writes a short error response and the caller closes the stream.
func refuse(c net.Conn, code int, why string) {
	// The guest learns that the request was refused and nothing about which rule
	// or why: it could use that to probe the policy. The reason, which the
	// callers also log and note for the operator (`scuro info`), stays on the
	// host; why is here for whoever reads the call site.
	_ = why
	body := http.StatusText(code) + "\n"
	c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		code, http.StatusText(code), len(body), body)
}

// checkRequest returns why req may not be forwarded on a stream inspected for
// host:port, or "" if it may. It holds for every inspected stream, read-only
// or not. The router re-serializes whatever passes, so anything the parser
// read differently from the server cannot be smuggled behind it.
func checkRequest(req *http.Request, host string, port int) string {
	if req.Method == http.MethodConnect {
		return "CONNECT is not allowed"
	}
	if req.ProtoMajor != 1 {
		return "only HTTP/1.x is supported"
	}
	if len(req.RequestURI) > maxRequestURI {
		return "URL is too long"
	}
	if req.URL.Scheme != "" || req.URL.Host != "" {
		return "absolute-form request targets are not allowed"
	}
	if !scrub.PathTarget(req) {
		return "the request target must be a path that starts with one slash"
	}
	if _, ok := req.Header["Trailer"]; ok {
		return "Trailer is not allowed"
	}
	if scrub.AsksUpgrade(req.Header) {
		return "Upgrade is not allowed"
	}
	if host == policy.HostDomain {
		// One destination, so the Host header cannot front for another site;
		// programs name it as they were told (127.0.0.1 through a local port,
		// host.scuro through the proxy). inspect rewrites it before sending.
		return ""
	}
	h, p, ok := strings.Cut(strings.ToLower(req.Host), ":")
	if normalizeHost(h) != host {
		return fmt.Sprintf("Host header %q is not the host this connection was allowed to (%s)", req.Host, host)
	}
	if ok && p != strconv.Itoa(port) {
		return fmt.Sprintf("Host header %q does not match port %d", req.Host, port)
	}
	return ""
}

// checkReadOnly returns why req may not pass a read_only rule for host:port,
// or "" if it may.
func checkReadOnly(req *http.Request, host string, port int) string {
	if !readOnlyMethods[req.Method] {
		return fmt.Sprintf("%s is not allowed (only GET, HEAD and OPTIONS)", req.Method)
	}
	if reason := checkRequest(req, host, port); reason != "" {
		return reason
	}
	if req.ContentLength != 0 || len(req.TransferEncoding) > 0 || req.Body != http.NoBody && req.Body != nil {
		return "a request body is not allowed"
	}
	for _, h := range []string{"Transfer-Encoding", "Expect"} {
		if _, ok := req.Header[h]; ok {
			return h + " is not allowed"
		}
	}
	if cl, ok := req.Header["Content-Length"]; ok && (len(cl) != 1 || cl[0] != "0") {
		return "a request body is not allowed"
	}
	return ""
}

// inspectRPM is the request rate cap for the VM.
func (r *Router) inspectRPM(vm *VM) int {
	if n := vm.Pol().Network.InspectRequestsPerMinute; n > 0 {
		return n
	}
	return policy.DefaultInspectRPM
}

type bucket struct {
	tokens float64
	last   time.Time
}

// allowInspect is a token bucket per destination host, refilled at rpm per
// minute, with a burst of a sixth of that (at least 10). The table of hosts is
// bounded. When it is full, a known host keeps its bucket, and a new host gets
// one only in place of a bucket that has refilled: dropping any other would
// hand its host a new burst.
func (v *VM) allowInspect(host string, rpm int) bool {
	burst := float64(rpm) / 6
	if burst < 10 {
		burst = 10
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.inspectRate == nil {
		v.inspectRate = map[string]*bucket{}
	}
	now := time.Now()
	b := v.inspectRate[host]
	if b == nil {
		if len(v.inspectRate) >= maxInspectHosts && !v.sweepInspect(now, rpm, burst) {
			return false
		}
		b = &bucket{tokens: burst, last: now}
		if v.Recovered() {
			b.tokens = 0
			b.last = v.recoveredAt
		}
		v.inspectRate[host] = b
	}
	b.tokens = b.at(now, rpm, burst)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// at is the number of tokens in b at now.
func (b *bucket) at(now time.Time, rpm int, burst float64) float64 {
	return min(burst, b.tokens+now.Sub(b.last).Seconds()*float64(rpm)/60)
}

// sweepInspect drops the buckets that have refilled and reports whether the
// table has room. A dropped host starts again with the same full bucket, so it
// gains nothing. The caller holds v.mu.
func (v *VM) sweepInspect(now time.Time, rpm int, burst float64) bool {
	if now.Sub(v.inspectSwept) < inspectSweepEvery {
		return false
	}
	v.inspectSwept = now
	for host, b := range v.inspectRate {
		if b.at(now, rpm, burst) >= burst {
			delete(v.inspectRate, host)
		}
	}
	return len(v.inspectRate) < maxInspectHosts
}
