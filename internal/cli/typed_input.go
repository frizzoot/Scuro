package cli

import (
	"os"
	"sync"
	"time"

	"scuro/internal/term"
)

const (
	maxTyped   = 1 << 20         // how much input waits for a VM that does not take it
	typedStall = 5 * time.Second // how long a VM can leave that much waiting
)

// typedInput is what the user typed and the VM did not take yet. Another goroutine
// sends it, so whoever reads the keys still sees the ones that leave the session
// while the VM takes nothing.
type typedInput struct {
	mu      sync.Mutex
	waiting []byte
	ready   chan struct{} // has a value after input was added
	room    chan struct{} // has a value after input was taken
}

func newTypedInput() *typedInput {
	return &typedInput{ready: make(chan struct{}, 1), room: make(chan struct{}, 1)}
}

// wake wakes the one who waits for c.
func wake(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// add gives b to the VM later. A paste that is faster than the VM waits here for
// room. It returns false when the VM takes nothing for typedStall: then the session
// must end, because input with a gap can be another command than the user meant.
// The end of stop ends the wait too.
func (t *typedInput) add(b []byte, stop <-chan struct{}) bool {
	for {
		t.mu.Lock()
		fits := len(t.waiting)+len(b) <= maxTyped
		if fits {
			t.waiting = append(t.waiting, b...)
		}
		t.mu.Unlock()
		if fits {
			wake(t.ready)
			return true
		}
		select {
		case <-t.room:
		case <-stop:
			return true
		case <-time.After(typedStall):
			return false
		}
	}
}

// take removes at most n bytes of the input.
func (t *typedInput) take(n int) []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	n = min(n, len(t.waiting))
	b := t.waiting[:n:n]
	if t.waiting = t.waiting[n:]; len(t.waiting) == 0 {
		t.waiting = nil
	}
	return b
}

// send writes the input in parts of at most n bytes. It ends with the first error,
// or after the input that waits when done is closed.
func (t *typedInput) send(done <-chan struct{}, n int, write func([]byte) error) {
	for last := false; ; {
		for b := t.take(n); len(b) > 0; b = t.take(n) {
			if write(b) != nil {
				return
			}
			wake(t.room)
		}
		if last {
			return
		}
		select {
		case <-t.ready:
		case <-done:
			last = true
		}
	}
}

// discardInput reads the rest of a paste from a terminal in raw mode until there is
// a pause. Otherwise it would reach the shell of this host, which runs it.
func discardInput(f *os.File) {
	buf := make([]byte, 4<<10)
	for last := time.Now(); time.Since(last) < 500*time.Millisecond; {
		n, err := term.ReadInput(f, buf)
		if err != nil {
			return
		}
		if n > 0 {
			last = time.Now()
		}
	}
}
