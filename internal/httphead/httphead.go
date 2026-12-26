// Package httphead reads HTTP messages from programs Scuro does not trust, with
// a bound on the size of a head and on the time it may take. The
// router uses it for inspected destinations and the guest agent for other VMs.
package httphead

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"time"
)

// Limit reads at most N bytes of R and then fails. The reader of a request head
// sets N before each one, and to a very large number once it has the head.
type Limit struct {
	R io.Reader
	N int
}

func (l *Limit) Read(b []byte) (int, error) {
	if l.N <= 0 {
		return 0, errors.New("request head too large")
	}
	if len(b) > l.N {
		b = b[:l.N]
	}
	n, err := l.R.Read(b)
	l.N -= n
	return n, err
}

// DefaultMaxBytes bounds one response head, interim responses included.
const DefaultMaxBytes = 64 << 10

// ErrTooLarge is returned for a response head over the limit.
var ErrTooLarge = errors.New("upstream response head exceeds limit")

// Input lets the existing HTTP parser consume an already bounded head
// with the original buffered body intact. Resetting the one bufio.Reader avoids
// accumulating nested readers on long-lived keep-alive connections.
type Input struct {
	Source  io.Reader
	pending []byte
}

func (r *Input) Read(p []byte) (int, error) {
	if len(r.pending) > 0 {
		n := copy(p, r.pending)
		r.pending = r.pending[n:]
		return n, nil
	}
	return r.Source.Read(p)
}

func boundedHead(br *bufio.Reader, limit int64) ([]byte, error) {
	var head []byte
	lineStart := 0
	for {
		fragment, err := br.ReadSlice('\n')
		if int64(len(fragment)) > limit-int64(len(head)) {
			return nil, ErrTooLarge
		}
		head = append(head, fragment...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return nil, err
		}
		line := head[lineStart:]
		if len(line) == 1 && line[0] == '\n' || len(line) == 2 && line[0] == '\r' && line[1] == '\n' {
			return head, nil
		}
		lineStart = len(head)
	}
}

// ReadResponse reads the next final response from br, which must read from
// input, and skips interim ones. All heads together may take limit bytes
// (DefaultMaxBytes if limit is not positive). The body stays unread.
func ReadResponse(br *bufio.Reader, input *Input, req *http.Request, limit int64) (*http.Response, error) {
	if limit <= 0 {
		limit = DefaultMaxBytes
	}
	remaining := limit
	for informational := 0; informational <= 16; informational++ {
		head, err := boundedHead(br, remaining)
		if err != nil {
			return nil, err
		}
		remaining -= int64(len(head))
		buffered, err := br.Peek(br.Buffered())
		if err != nil {
			return nil, err
		}
		replay := make([]byte, 0, len(head)+len(buffered)+len(input.pending))
		replay = append(replay, head...)
		replay = append(replay, buffered...)
		replay = append(replay, input.pending...)
		input.pending = replay
		br.Reset(input)
		resp, err := http.ReadResponse(br, req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode < 100 || resp.StatusCode >= 200 || resp.StatusCode == 101 {
			return resp, nil
		}
		resp.Body.Close()
	}
	return nil, errors.New("too many informational responses")
}

// Conn enforces a fixed total head deadline in addition to streaming
// idle deadlines. A slow byte trickle must not keep a response head alive forever.
type Conn struct {
	net.Conn
	Idle         time.Duration
	HeadDeadline time.Time
}

func (c *Conn) Read(p []byte) (int, error) {
	d := time.Now().Add(c.Idle)
	if !c.HeadDeadline.IsZero() && c.HeadDeadline.Before(d) {
		d = c.HeadDeadline
	}
	c.Conn.SetReadDeadline(d)
	return c.Conn.Read(p)
}
func (c *Conn) Write(p []byte) (int, error) {
	c.Conn.SetWriteDeadline(time.Now().Add(c.Idle))
	return c.Conn.Write(p)
}
