package dashboard

import (
	"errors"
	"strings"
	"sync"
	"time"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
)

// The reader behind Live View: one status stream (helperipc.OpWatch) of the
// boot on screen, read beside the loop. It keeps the newest of each part and
// tells the loop that something changed, so a loop that is busy, for example
// while an SSH session has the terminal, holds up neither the stream nor the
// service.

// livePhase is how the stream stands.
type livePhase int

const (
	liveOpening livePhase = iota // no answer yet
	liveOn
	liveLost    // the connection ended and is tried again
	liveOver    // this boot of the VM has ended
	liveRefused // the service gives no stream, and will not
)

// liveStatus is what is known of the boot on screen.
type liveStatus struct {
	phase livePhase
	why   string                // the service's words for liveRefused, and for liveOver without a record
	rec   helperipc.WatchRecord // the newest of each part. VM is nil before the first record
	at    time.Time             // when the last record came
}

// add puts a record over the earlier ones. A snapshot has every part, so
// nothing of an earlier connection is left.
func (s *liveStatus) add(r helperipc.WatchRecord, now time.Time) {
	old := s.rec
	s.rec, s.at, s.phase, s.why = r, now, liveOn, ""
	if r.Record == helperipc.WatchSnapshot {
		return
	}
	if r.VM == nil {
		s.rec.VM = old.VM
	}
	if r.Resources == nil {
		s.rec.Resources = old.Resources
	}
	if r.Network == nil {
		s.rec.Network = old.Network
	}
	if r.Budget == nil {
		s.rec.Budget = old.Budget
	}
	if r.Controls == nil {
		s.rec.Controls = old.Controls
	}
	if r.Record == helperipc.WatchEnded {
		s.phase = liveOver
	}
}

// liveSource is an open stream (daemon.WatchStream).
type liveSource interface {
	Next() (helperipc.WatchRecord, error)
	Close() error
}

// openLiveStream opens the stream of one boot.
func openLiveStream(name, instance string) (liveSource, error) {
	w, err := daemon.OpenWatch(app.DaemonSocket, name, instance, daemon.WatchSilence)
	if err != nil {
		return nil, err
	}
	return w, nil
}

// liveReader reads the stream of one boot at a time.
type liveReader struct {
	open    func(name, instance string) (liveSource, error)
	changed chan struct{} // capacity 1: status has news

	name, instance string // the boot being read, "" when none
	feed           *liveFeed
}

func newLiveReader(open func(name, instance string) (liveSource, error)) *liveReader {
	return &liveReader{open: open, changed: make(chan struct{}, 1)}
}

// follow reads the stream of this boot from now on, and no other. An empty
// instance reads none.
func (r *liveReader) follow(name, instance string) {
	if name == r.name && instance == r.instance {
		return
	}
	if r.feed != nil {
		r.feed.end()
		r.feed = nil
	}
	r.name, r.instance = name, instance
	if instance != "" {
		r.feed = &liveFeed{changed: r.changed, done: make(chan struct{})}
		go r.feed.run(func() (liveSource, error) { return r.open(name, instance) })
	}
}

// status is the newest state of the boot that follow named.
func (r *liveReader) status() (liveStatus, bool) {
	if r.feed == nil {
		return liveStatus{}, false
	}
	r.feed.mu.Lock()
	defer r.feed.mu.Unlock()
	return r.feed.st, true
}

// liveFeed is the goroutine of one boot.
type liveFeed struct {
	changed chan struct{}
	done    chan struct{} // closed by end

	mu  sync.Mutex
	st  liveStatus
	src liveSource // open now, for end to close
}

func (f *liveFeed) end() {
	close(f.done)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.src != nil {
		f.src.Close()
	}
}

// update changes the status and tells the loop.
func (f *liveFeed) update(change func(*liveStatus)) {
	f.mu.Lock()
	change(&f.st)
	f.mu.Unlock()
	select {
	case f.changed <- struct{}{}:
	default: // it has not read the last news yet and gets both
	}
}

// liveRetry is the wait before the stream is opened again, twice as long
// after each attempt that gave no record, up to liveRetryMost.
const (
	liveRetry     = time.Second
	liveRetryMost = 8 * time.Second
)

func (f *liveFeed) run(open func() (liveSource, error)) {
	for wait := liveRetry; ; wait = min(wait*2, liveRetryMost) {
		src, err := open()
		var no *daemon.WatchRefusedError
		switch {
		case errors.As(err, &no) && f.opening() && strings.HasSuffix(no.Msg, helperipc.NoWatchText):
			// The VM starts: the list has it and the router does not yet.
			wait = liveRetry / 2
			f.update(func(s *liveStatus) { s.phase = liveOpening })
			if f.pause(wait) {
				return
			}
			continue
		case errors.As(err, &no):
			f.update(func(s *liveStatus) {
				s.phase, s.why = liveRefused, no.Msg
				if strings.HasSuffix(no.Msg, helperipc.NoWatchText) || strings.Contains(no.Msg, helperipc.OtherBootText) {
					s.phase = liveOver
				}
			})
			return
		case errors.Is(err, daemon.ErrCLIUserDenied):
			f.update(func(s *liveStatus) { s.phase, s.why = liveRefused, err.Error() })
			return
		case err == nil:
			records, over := f.read(src)
			if over {
				return
			}
			if records {
				wait = liveRetry
			}
		}
		f.update(func(s *liveStatus) { s.phase = liveLost })
		if f.pause(wait) {
			return
		}
	}
}

// opening reports that no record of this boot has come yet.
func (f *liveFeed) opening() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.st.rec.VM == nil
}

// pause waits and reports whether the feed has ended.
func (f *liveFeed) pause(d time.Duration) (ended bool) {
	select {
	case <-f.done:
		return true
	case <-time.After(d):
		return false
	}
}

// read takes the records of one connection until it ends. over says that no
// other connection is to follow.
func (f *liveFeed) read(src liveSource) (records, over bool) {
	f.mu.Lock()
	select {
	case <-f.done:
		f.mu.Unlock()
		src.Close()
		return false, true
	default:
	}
	f.src = src
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.src = nil
		f.mu.Unlock()
		src.Close()
	}()
	for {
		rec, err := src.Next()
		select {
		case <-f.done:
			return records, true
		default:
		}
		if err != nil {
			return records, false
		}
		records = true
		f.update(func(s *liveStatus) { s.add(rec, time.Now()) })
		if rec.Record == helperipc.WatchEnded {
			return true, true
		}
	}
}
