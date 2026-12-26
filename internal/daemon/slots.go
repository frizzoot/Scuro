package daemon

import "sync"

// How many connections the CLI socket serves at once. A call is one request
// and its answer. A stream is a forwarded connection, a command, a console, a
// peer link or a backup, which can stay open for days. They are counted apart,
// so that open streams never keep anyone from stopping a VM, and per user, so
// that no user can use up what the others need. Root has a share of its own.
const (
	maxUserCalls   = 32
	maxUserStreams = 128
	maxCalls       = 128
	maxStreams     = 384
)

// slots counts the open calls and streams per uid.
type slots struct {
	mu   sync.Mutex
	used map[slotKey]int
	// total counts what users other than root hold, by kind.
	total map[bool]int
}

type slotKey struct {
	uid    int
	stream bool
}

// take reserves one slot for uid and returns the function that gives it back,
// or false when the user or all users together hold too many.
func (s *slots) take(uid int, stream bool) (func(), bool) {
	mine, all := maxUserCalls, maxCalls
	if stream {
		mine, all = maxUserStreams, maxStreams
	}
	k := slotKey{uid, stream}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.used[k] >= mine || uid != 0 && s.total[stream] >= all {
		return nil, false
	}
	if s.used == nil {
		s.used, s.total = map[slotKey]int{}, map[bool]int{}
	}
	s.used[k]++
	if uid != 0 {
		s.total[stream]++
	}
	return sync.OnceFunc(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.used[k]--; s.used[k] == 0 {
			delete(s.used, k)
		}
		if uid != 0 {
			s.total[stream]--
		}
	}), true
}
