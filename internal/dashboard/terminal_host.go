package dashboard

import (
	"sync"
	"time"

	"scuro/internal/cli"
)

// terminalEvery is the shortest time between two frames for the output of the
// terminal in Live View. The first output after a pause shows at once.
const terminalEvery = 15 * time.Millisecond

// openLiveSession opens the terminal of Live View. Tests replace it.
var openLiveSession = func(name, instance string, ssh bool, cols, rows int) (terminalSession, error) {
	t, err := cli.OpenTerminal(name, instance, ssh, cols, rows)
	if err != nil {
		return nil, err
	}
	return t, nil
}

// terminalHost opens and closes the session of the terminal in Live View for
// the loop. Neither holds up the loop.
type terminalHost struct {
	changed <-chan struct{}     // the session has news. nil without one
	opened  chan terminalAnswer // the answers of openLiveSession
	later   *time.Timer         // draws what came too soon after the last frame
	waiting bool                // for later

	cur   *liveTerminal
	asked bool // for the session of cur
	ends  sync.WaitGroup
}

type terminalAnswer struct {
	t       *liveTerminal
	session terminalSession
	err     error
}

func newTerminalHost() *terminalHost {
	h := &terminalHost{opened: make(chan terminalAnswer, 1), later: time.NewTimer(time.Hour)}
	h.later.Stop()
	return h
}

// follow makes t, which can be nil, the only terminal. It opens the session
// when the size is known, which is after the first frame.
func (h *terminalHost) follow(t *liveTerminal) {
	if h.cur != t {
		if h.cur != nil {
			h.end(h.cur.session)
		}
		h.cur, h.asked, h.changed = t, false, nil
	}
	if t == nil || h.asked || t.cols == 0 {
		return
	}
	h.asked = true
	h.ends.Add(1)
	go func(name, instance string, ssh bool, cols, rows int) {
		defer h.ends.Done()
		s, err := openLiveSession(name, instance, ssh, cols, rows)
		h.opened <- terminalAnswer{t, s, err}
	}(t.name, t.instance, t.ssh, t.cols, t.rows)
}

// answer gives the model a session that was opened, or ends it when the person
// has left meanwhile.
func (h *terminalHost) answer(m *dashModel, a terminalAnswer) {
	if a.t != h.cur || a.t != m.terminal {
		h.end(a.session)
		return
	}
	m.terminalOpened(a.t, a.session, a.err)
	if a.err == nil {
		h.changed = a.session.Changed()
	}
}

// end closes a session, which can wait for its programs.
func (h *terminalHost) end(s terminalSession) {
	if s != nil {
		h.ends.Add(1)
		go func() {
			defer h.ends.Done()
			s.Close()
		}()
	}
}

// due reports that news of the session can be drawn now. Else later fires.
func (h *terminalHost) due(last time.Time) bool {
	wait := terminalEvery - time.Since(last)
	if wait > 0 && !h.waiting {
		h.waiting = true
		h.later.Reset(wait)
	}
	return wait <= 0
}

// close ends the session, and waits until nothing of it is left.
func (h *terminalHost) close() {
	h.follow(nil)
	done := make(chan struct{})
	go func() {
		h.ends.Wait()
		close(done)
	}()
	for {
		select {
		case a := <-h.opened:
			if a.session != nil {
				a.session.Close()
			}
		case <-done:
			return
		case <-time.After(3 * time.Second):
			return // the service does not answer
		}
	}
}
