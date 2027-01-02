package router

import (
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"scuro/internal/policy"
)

type closeWriter interface{ CloseWrite() error }

// spliceBuffers keeps the buffers of streams that ended for new ones. The next
// stream can belong to another VM, so putSpliceBuffer empties them first.
var spliceBuffers = sync.Pool{New: func() any { return new([64 << 10]byte) }}

func getSpliceBuffer() *[64 << 10]byte { return spliceBuffers.Get().(*[64 << 10]byte) }

func putSpliceBuffer(b *[64 << 10]byte) {
	clear(b[:])
	spliceBuffers.Put(b)
}

func deadlineRefresh(idle time.Duration) time.Duration {
	if idle <= 0 {
		return 0
	}
	return min(time.Second, idle/4)
}

// splice copies both ways until both directions finish or the stream is
// idle for longer than idle. Data in one direction keeps the other open too: a
// long download sends nothing back. EOF in one direction half-closes the other.
// From then on, halfIdle is the limit, because the program at that end can be gone.
func splice(a, b net.Conn, idle, halfIdle time.Duration) {
	var wg sync.WaitGroup
	var mu sync.Mutex // for idle, with the deadlines that come from it
	refresh := deadlineRefresh(min(idle, halfIdle))
	wg.Add(2)
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		data := getSpliceBuffer()
		defer putSpliceBuffer(data)
		buf := data[:]
		var lastRead, lastWrite time.Time
		for {
			now := time.Now()
			if lastRead.IsZero() || now.Sub(lastRead) >= refresh {
				mu.Lock()
				src.SetReadDeadline(now.Add(idle))
				mu.Unlock()
				lastRead = now
			}
			n, err := src.Read(buf)
			if n > 0 {
				now = time.Now()
				if lastWrite.IsZero() || now.Sub(lastWrite) >= refresh {
					mu.Lock()
					dst.SetDeadline(now.Add(idle))
					mu.Unlock()
					lastWrite = now
				}
				if _, werr := dst.Write(buf[:n]); werr != nil {
					a.Close()
					b.Close()
					return
				}
			}
			if err != nil {
				if err == io.EOF {
					if cw, ok := dst.(closeWriter); ok {
						mu.Lock()
						idle = halfIdle
						dst.SetReadDeadline(time.Now().Add(idle))
						mu.Unlock()
						cw.CloseWrite()
						return
					}
				}
				a.Close()
				b.Close()
				return
			}
		}
	}
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
}

// stream is one open spliced connection, as policy sees it.
type stream struct {
	from *VM        // nil: the host (scuro forward)
	to   *VM        // nil: outside the host
	host string     // outside destination by name (normalized), or
	addr netip.Addr // outside destination by IP literal
	// inspect: the stream was let through a read_only rule or goes to a host
	// that gets a credential swap, so the router reads every request on it.
	inspect bool
	// writing is set while an inspected stream carries a request that a
	// read_only rule would refuse.
	writing atomic.Bool
	port    int
	// service is the address behind host.scuro that the stream was opened to.
	service netip.Addr
	// rpeer is set for a stream to or from a VM on a paired host. With from
	// set, the stream goes out to VM rvm on that host; with to set, it comes
	// in from workload rfrom there.
	rpeer, rvm, rfrom string
	close             func()
	cut               bool // closed by Revalidate; guarded by Router.streamsMu
	exec              bool // a host command or file copy (host_exec)
}

func (r *Router) track(s *stream) {
	r.streamsMu.Lock()
	defer r.streamsMu.Unlock()
	if r.streams == nil {
		r.streams = map[*stream]struct{}{}
	}
	r.streams[s] = struct{}{}
}

func (r *Router) untrack(s *stream) {
	r.streamsMu.Lock()
	delete(r.streams, s)
	r.streamsMu.Unlock()
}

// allowedNow re-runs the policy decision that let s open, against the
// policies in force now.
func (s *stream) allowedNow() bool {
	switch {
	case s.exec:
		return s.to != nil && s.to.Pol().Network.HostExec
	case s.rpeer != "" && s.from != nil:
		return allowRemote(s.from.Pol(), s.rpeer, s.rvm, s.port)
	case s.rpeer != "":
		return s.to != nil && allowRemoteIn(s.to.Pol(), s.rpeer, s.rfrom, s.port)
	case s.from == nil:
		return s.to != nil && allowHostForward(s.to.Pol(), s.port)
	case s.to != nil:
		return allowRoute(s.from.Pol(), s.to.Pol(), s.port)
	case s.addr.IsValid():
		return allowAddr(s.from.Pol(), s.addr, s.port)
	}
	access := hostAccess(s.from.Pol(), s.host, s.port)
	if s.host == policy.HostDomain {
		// The same port may name another service now.
		hs, _ := hostService(s.from.Pol(), s.port)
		if addr, ok := hostServiceAddr(hs); !ok || addr != s.service {
			return false
		}
	}
	if s.inspect {
		// Every new request is checked against the policy in force, so a
		// stream that is still allowed, in either mode, may carry on. A
		// request that is under way was checked against the old one.
		return s.host != "" && (access == policy.AccessFull || access != "" && !s.writing.Load())
	}
	// An opaque stream must not outlive its full rule: a read_only rule
	// cannot be enforced on bytes the router does not read.
	return s.host != "" && access == policy.AccessFull
}

// refusedNow says why allowedNow is false for a stream from a VM.
func (s *stream) refusedNow() Cause {
	switch {
	case s.rpeer != "":
		return RemoteRouteNotAllowed
	case s.to != nil:
		return RouteNotAllowed
	case s.addr.IsValid():
		return AddressNotAllowed
	case hostAccess(s.from.Pol(), s.host, s.port) != "":
		return PolicyChanged // to read-only, for a stream that is not inspected
	}
	return hostRefused(s.from.Pol(), s.host, s.port)
}

// Revalidate closes every open stream the policies in force no longer allow,
// so taking access away takes effect at once rather than when the stream
// ends. It returns how many it closed.
func (r *Router) Revalidate() int {
	r.streamsMu.Lock()
	var cut []*stream
	for s := range r.streams {
		// A stream already cut stays tracked until its splice returns;
		// count and close each one only once.
		if !s.cut && !s.allowedNow() {
			s.cut = true
			cut = append(cut, s)
		}
	}
	r.streamsMu.Unlock()
	for _, s := range cut {
		s.close()
		from := "host"
		if s.from != nil {
			from = s.from.Name
		}
		r.Log.Info("closed a stream the new policy no longer allows", "from", from, "port", s.port)
	}
	return len(cut)
}

// execDrain bounds how long spliceExec keeps delivering the guest's last
// bytes after the guest stopped taking input.
const execDrain = 10 * time.Second

// spliceExec is splice for a host command (host is the caller, guest the
// agent). A command may finish, and the agent close its end, while input
// from the caller is still on its way. A failed write to the guest then only
// ends the input direction: the guest's output, which ends with the exit
// status, is still delivered, for at most execDrain. Once the guest's output
// ends, the input direction stops too, so the session slot is released
// without waiting on the caller. Any other failure, a stream that is idle in
// both directions, or a caller that goes away still ends both at once.
func spliceExec(host, guest net.Conn, idle time.Duration) {
	closeBoth := func() { host.Close(); guest.Close() }
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		outDone bool
		drain   *time.Timer
	)
	refresh := deadlineRefresh(idle)
	wg.Add(2)
	// Guest to caller: the output and the exit status.
	go func() {
		defer wg.Done()
		defer func() {
			mu.Lock()
			defer mu.Unlock()
			outDone = true
			if drain != nil {
				drain.Stop()
			}
			// Release an input direction blocked on the caller or on a
			// guest that no longer reads.
			host.SetReadDeadline(time.Now())
			guest.SetWriteDeadline(time.Now())
		}()
		data := getSpliceBuffer()
		defer putSpliceBuffer(data)
		buf := data[:]
		var lastRead, lastWrite time.Time
		for {
			now := time.Now()
			if lastRead.IsZero() || now.Sub(lastRead) >= refresh {
				guest.SetReadDeadline(now.Add(idle))
				lastRead = now
			}
			n, err := guest.Read(buf)
			if n > 0 {
				now = time.Now()
				if lastWrite.IsZero() || now.Sub(lastWrite) >= refresh {
					host.SetDeadline(now.Add(idle))
					lastWrite = now
				}
				if _, werr := host.Write(buf[:n]); werr != nil {
					closeBoth()
					return
				}
			}
			if err != nil {
				if err == io.EOF {
					if cw, ok := host.(closeWriter); ok {
						cw.CloseWrite()
						return
					}
				}
				closeBoth()
				return
			}
		}
	}()
	// Caller to guest: the command's input.
	go func() {
		defer wg.Done()
		data := getSpliceBuffer()
		defer putSpliceBuffer(data)
		buf := data[:]
		var lastRead, lastWrite time.Time
		for {
			now := time.Now()
			mu.Lock()
			if outDone {
				mu.Unlock()
				return
			}
			if lastRead.IsZero() || now.Sub(lastRead) >= refresh {
				host.SetReadDeadline(now.Add(idle))
				lastRead = now
			}
			mu.Unlock()
			n, err := host.Read(buf)
			if n > 0 {
				now = time.Now()
				mu.Lock()
				if outDone {
					mu.Unlock()
					return
				}
				if lastWrite.IsZero() || now.Sub(lastWrite) >= refresh {
					guest.SetDeadline(now.Add(idle))
					lastWrite = now
				}
				mu.Unlock()
				if _, werr := guest.Write(buf[:n]); werr != nil {
					// The guest takes no more input; let its output finish.
					mu.Lock()
					if !outDone {
						drain = time.AfterFunc(execDrain, closeBoth)
					}
					mu.Unlock()
					return
				}
			}
			if err != nil {
				mu.Lock()
				over := outDone
				mu.Unlock()
				if over {
					return
				}
				// The caller ends input with a frame, never a half-close,
				// so EOF here means it went away: end the command now.
				closeBoth()
				return
			}
		}
	}()
	wg.Wait()
	host.SetReadDeadline(time.Time{})
}
