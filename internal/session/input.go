package session

import (
	"io"
	"sync"
)

// maxWaiting is how much input can wait for a command that does not read it.
const maxWaiting = 4 << 20

// input gives a command its standard input without a wait for the command, so
// that one command cannot delay the requests for the others.
type input struct {
	pipe io.WriteCloser

	mu      sync.Mutex
	changed *sync.Cond
	waiting []byte
	ended   bool // nothing comes any more
}

func newInput(pipe io.WriteCloser) *input {
	in := &input{pipe: pipe}
	in.changed = sync.NewCond(&in.mu)
	return in
}

// add reports false if too much is waiting.
func (in *input) add(b []byte) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.ended {
		return true
	}
	if len(in.waiting)+len(b) > maxWaiting {
		return false
	}
	in.waiting = append(in.waiting, b...)
	in.changed.Signal()
	return true
}

// end closes the standard input after what is waiting.
func (in *input) end() {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.ended = true
	in.changed.Signal()
}

// stop closes the standard input at once.
func (in *input) stop() {
	in.pipe.Close()
	in.end()
}

func (in *input) copy() {
	defer in.pipe.Close()
	in.mu.Lock()
	defer in.mu.Unlock()
	for {
		for len(in.waiting) == 0 && !in.ended {
			in.changed.Wait()
		}
		if len(in.waiting) == 0 {
			return
		}
		b := in.waiting
		in.waiting = nil
		in.mu.Unlock()
		_, err := in.pipe.Write(b)
		in.mu.Lock()
		if err != nil {
			in.ended, in.waiting = true, nil
			return
		}
	}
}
