package router

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"scuro/internal/accept"
)

// These budgets are host-owned and shared by connect and enrollment listeners.
// Connection seats last for the whole stream; authentication seats last only
// through the initial authentication work. No queue or rejection goroutine.
type admission struct {
	mu                      sync.Mutex
	connections, handshakes int
	peers                   map[*VM][2]int
	rejected                uint64
	lastReport              time.Time
}

const (
	DefaultMaxConnections      = 1024
	DefaultMaxConnectionsPerVM = 256
	DefaultMaxHandshakes       = 64
	DefaultMaxHandshakesPerVM  = 8
)

func isListenerClosed(err error) bool { return errors.Is(err, net.ErrClosed) }

func positive(n, fallback int) int {
	if n <= 0 {
		return fallback
	}
	return n
}

func (r *Router) reserveAdmission(vm *VM, auth bool) (func(), func(), bool) {
	a := &r.admission
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.peers[vm]
	if a.connections >= positive(r.MaxConnections, DefaultMaxConnections) || p[0] >= positive(r.MaxConnectionsPerVM, DefaultMaxConnectionsPerVM) {
		return nil, nil, false
	}
	if auth && (a.handshakes >= positive(r.MaxHandshakes, DefaultMaxHandshakes) || p[1] >= positive(r.MaxHandshakesPerVM, DefaultMaxHandshakesPerVM)) {
		return nil, nil, false
	}
	if a.peers == nil {
		a.peers = map[*VM][2]int{}
	}
	a.connections++
	p[0]++
	if auth {
		a.handshakes++
		p[1]++
	}
	a.peers[vm] = p
	var connectionOnce, authOnce sync.Once
	finishAuth := func() {
		authOnce.Do(func() {
			if !auth {
				return
			}
			a.mu.Lock()
			defer a.mu.Unlock()
			p := a.peers[vm]
			p[1]--
			a.handshakes--
			a.peers[vm] = p
		})
	}
	release := func() {
		connectionOnce.Do(func() {
			finishAuth()
			a.mu.Lock()
			defer a.mu.Unlock()
			p := a.peers[vm]
			p[0]--
			a.connections--
			if p[0] == 0 {
				delete(a.peers, vm)
			} else {
				a.peers[vm] = p
			}
		})
	}
	return release, finishAuth, true
}

func (r *Router) rejectAdmission(c net.Conn, reason string) {
	c.Close()
	a := &r.admission
	a.mu.Lock()
	a.rejected++
	if time.Since(a.lastReport) < 30*time.Second {
		a.mu.Unlock()
		return
	}
	count := a.rejected
	a.rejected = 0
	a.lastReport = time.Now()
	a.mu.Unlock()
	r.Log.Warn("router connections refused", "reason", reason, "count", count)
}

// serve owns accepted connections and their workers. Listener closure cancels
// outstanding dials and closes sockets before joining workers.
func (r *Router) serve(l net.Listener, peer PeerCID, enroll bool) error {
	ctx, cancel := context.WithCancel(context.Background())
	var mu sync.Mutex
	active := map[net.Conn]bool{}
	var workers sync.WaitGroup
	defer func() {
		cancel()
		mu.Lock()
		connections := make([]net.Conn, 0, len(active))
		for c := range active {
			connections = append(connections, c)
		}
		mu.Unlock()
		for _, c := range connections {
			c.Close()
		}
		workers.Wait()
	}()
	for {
		c, err := accept.Next(l, func(err error) {
			r.Log.Warn("could not accept a guest connection. Trying again", "err", err)
		})
		if err != nil {
			if isListenerClosed(err) {
				return nil
			}
			return err
		}
		cid, ok := peer(c)
		vm, found := r.VMs.ByCID(cid)
		if !ok || !found || (enroll && (!vm.Secure || r.ID == nil)) {
			r.rejectAdmission(c, "unknown or ineligible peer")
			continue
		}
		release, finishAuth, ok := r.reserveAdmission(vm, vm.Secure)
		if !ok {
			if !enroll {
				vm.noteOverload()
			}
			r.rejectAdmission(c, "capacity")
			continue
		}
		mu.Lock()
		active[c] = true
		mu.Unlock()
		workers.Add(1)
		go func(c net.Conn, vm *VM) {
			defer workers.Done()
			defer release()
			defer c.Close()
			defer func() { mu.Lock(); delete(active, c); mu.Unlock() }()
			what := "connect"
			if enroll {
				what = "enroll"
			}
			r.guard(c, vm.Name, what, func() {
				if enroll {
					r.Enroll(c, vm)
				} else {
					r.acceptContext(ctx, c, vm, finishAuth)
				}
			})
		}(c, vm)
	}
}
