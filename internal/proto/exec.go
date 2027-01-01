package proto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

// TypeExecReply answers an exec request on ServicePort with a ConnectReply.
// After an OK reply for run, put or get, the connection carries exec frames.
const TypeExecReply Type = 10

// Exec kinds. Run starts Argv. TTY starts Argv with a terminal. Put unpacks a
// tar stream sent as stdin into Path; Get writes a tar stream of Path to stdout.
const (
	ExecRun   = "run"
	ExecTTY   = "tty"
	ExecPut   = "put"
	ExecGet   = "get"
	ExecCheck = "check"
)

// MsgHostExecOff is the reason the router gives when a VM's policy has no
// host_exec. `scuro cp` looks for it to fall back to ssh.
const MsgHostExecOff = "host_exec is off in this VM's policy"

// LostExecReply says that a request of this kind got no reply from whom. The agent
// starts a command before it replies, so the command can have run.
func LostExecReply(whom, kind string) string {
	lost := "Scuro lost contact with " + whom + " before it could confirm "
	switch kind {
	case ExecCheck:
		return lost + "that the VM takes commands"
	case ExecPut, ExecGet:
		return lost + "whether the copy started. Check the files before copying again"
	}
	return lost + "whether the command started. Check its effects before running it again"
}

// Limits the agent and the router enforce on an exec request.
const (
	MaxExecArgs     = 256
	MaxExecArgBytes = 8 << 10
	MaxExecChunk    = 32 << 10
)

// ExecRequest says what to run. The command always runs as the workload's
// unprivileged user, with the workload's restrictions.
type ExecRequest struct {
	Kind string   `json:"kind,omitempty"` // run (default), tty, put, get or check
	Argv []string `json:"argv,omitempty"` // run and tty: the command; argv[0] is looked up on the workload's PATH
	Dir  string   `json:"dir,omitempty"`  // run and tty: working directory (absolute); default the workload's
	Env  []string `json:"env,omitempty"`  // run and tty: extra KEY=VALUE entries
	// Path is the destination of a put or the source of a get; Recursive lets a
	// get include directories.
	Path      string `json:"path,omitempty"`
	Recursive bool   `json:"recursive,omitempty"`
	// Size is the first size of the terminal of a tty. In a check it asks
	// whether the agent can give a terminal. An agent from before terminals
	// does not know the field and closes the connection without a reply.
	Size *ExecSize `json:"size,omitempty"`
}

// ExecSize is the size of a terminal in characters.
type ExecSize struct {
	Cols uint16 `json:"cols"`
	Rows uint16 `json:"rows"`
}

// MaxExecSize is the largest number of columns or rows. Programs take memory
// for every character of the screen.
const MaxExecSize = 2000

func (s ExecSize) valid() bool {
	return s.Cols > 0 && s.Rows > 0 && s.Cols <= MaxExecSize && s.Rows <= MaxExecSize
}

// Payload is the payload of an ExecResize frame.
func (s ExecSize) Payload() []byte {
	return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, s.Cols), s.Rows)
}

// ParseExecSize reads the payload of an ExecResize frame.
func ParseExecSize(b []byte) (ExecSize, error) {
	if len(b) != 4 {
		return ExecSize{}, ErrExecFrame
	}
	s := ExecSize{Cols: binary.BigEndian.Uint16(b), Rows: binary.BigEndian.Uint16(b[2:])}
	if !s.valid() {
		return ExecSize{}, ErrExecFrame
	}
	return s, nil
}

// Exec frame channels. After the reply, every frame is a 1-byte channel, a
// 4-byte big-endian length and that many bytes.
const (
	ExecStdin    byte = 0 // host to guest: bytes for the command's stdin
	ExecStdout   byte = 1 // guest to host; all output of a terminal
	ExecStderr   byte = 2 // guest to host
	ExecExit     byte = 3 // guest to host, last frame: 4 bytes, the exit status as a big-endian int32
	ExecStdinEOF byte = 4 // host to guest: no more stdin (empty)
	ExecResize   byte = 5 // host to guest: the terminal has a new size (ExecSize)
)

// ErrExecFrame is returned for a frame that breaks the format.
var ErrExecFrame = errors.New("proto: bad exec frame")

// execHeader is the size of the channel and the length before the data.
const execHeader = 5

// ExecFrameWriter writes frames to W through one buffer that it keeps. Only one
// goroutine may use it at a time.
type ExecFrameWriter struct {
	W   io.Writer
	buf []byte
}

// WriteFrame writes one frame. data may be at most MaxExecChunk bytes.
func (e *ExecFrameWriter) WriteFrame(ch byte, data []byte) error {
	if len(data) > MaxExecChunk {
		return fmt.Errorf("%w: %d bytes", ErrExecFrame, len(data))
	}
	if n := execHeader + len(data); cap(e.buf) < n {
		e.buf = make([]byte, 0, min(execHeader+MaxExecChunk, max(n, 2*cap(e.buf))))
	}
	e.buf = binary.BigEndian.AppendUint32(append(e.buf[:0], ch), uint32(len(data)))
	e.buf = append(e.buf, data...) // one write for the whole frame
	n, err := e.W.Write(e.buf)
	if err == nil && n != len(e.buf) {
		return io.ErrShortWrite
	}
	return err
}

// WriteExecFrame writes one frame. data may be at most MaxExecChunk bytes.
func WriteExecFrame(w io.Writer, ch byte, data []byte) error {
	e := ExecFrameWriter{W: w}
	return e.WriteFrame(ch, data)
}

// ExecFrameReader reads frames from R into one buffer that it keeps.
type ExecFrameReader struct {
	R      io.Reader
	header [execHeader]byte
	buf    []byte
}

// ReadFrame reads one frame. Its data is valid until the next call.
func (e *ExecFrameReader) ReadFrame() (byte, []byte, error) {
	return e.ReadExecFrameInto(e.buf)
}

// ReadExecFrameInto uses the capacity of dst for this frame. A larger frame
// grows the retained buffer. The returned slice aliases dst when it fits.
func (e *ExecFrameReader) ReadExecFrameInto(dst []byte) (byte, []byte, error) {
	h := e.header[:]
	if _, err := io.ReadFull(e.R, h); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[1:])
	if n > MaxExecChunk || h[0] > ExecResize {
		return 0, nil, ErrExecFrame
	}
	if cap(dst) < int(n) {
		dst = make([]byte, n, min(MaxExecChunk, max(int(n), 2*cap(dst))))
	}
	e.buf = dst
	data := e.buf[:n:n]
	if _, err := io.ReadFull(e.R, data); err != nil {
		if err == io.EOF { // io.EOF means the end between two frames
			err = io.ErrUnexpectedEOF
		}
		return 0, nil, err
	}
	return h[0], data, nil
}

// ReadExecFrame reads one frame. The returned data is newly allocated.
func ReadExecFrame(r io.Reader) (byte, []byte, error) {
	e := ExecFrameReader{R: r}
	return e.ReadFrame()
}

// ExecStatus encodes and decodes the payload of an ExecExit frame.
func ExecStatus(code int32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(code))
	return b[:]
}

func ParseExecStatus(b []byte) (int32, error) {
	if len(b) != 4 {
		return 0, ErrExecFrame
	}
	return int32(binary.BigEndian.Uint32(b)), nil
}

// ErrUnknownKind is the Validate error for a request kind this build does
// not know. An agent answers it with CodeUnsupported.
var ErrUnknownKind = errors.New("unknown kind")

// Validate checks an exec request before it is run or forwarded.
func (r *ExecRequest) Validate() error {
	switch r.Kind {
	case "", ExecRun, ExecTTY:
		if r.Kind == ExecTTY && (r.Size == nil || !r.Size.valid()) {
			return errors.New("a terminal needs a size")
		}
		if r.Kind != ExecTTY && r.Size != nil {
			return errors.New("only a terminal has a size")
		}
		if len(r.Argv) == 0 || r.Argv[0] == "" {
			return errors.New("no command")
		}
		if r.Path != "" || r.Recursive {
			return errors.New("a command has no path")
		}
	case ExecPut, ExecGet:
		if r.Path == "" {
			return errors.New("no path")
		}
		if len(r.Argv) != 0 || len(r.Env) != 0 || r.Dir != "" || r.Size != nil || r.Recursive && r.Kind == ExecPut {
			return errors.New("a copy accepts only a path")
		}
	case ExecCheck:
		if len(r.Argv) != 0 || len(r.Env) != 0 || r.Dir != "" || r.Path != "" || r.Recursive {
			return errors.New("exec check accepts no workload arguments")
		}
		return nil
	default:
		return fmt.Errorf("%w %q", ErrUnknownKind, r.Kind)
	}
	if len(r.Argv) > MaxExecArgs || len(r.Env) > MaxExecArgs {
		return errors.New("too many arguments")
	}
	total := len(r.Path) + len(r.Dir)
	if strings.ContainsRune(r.Path+r.Dir, 0) {
		return errors.New("NUL byte in a path")
	}
	for _, a := range append(append([]string{}, r.Argv...), r.Env...) {
		total += len(a)
		if strings.ContainsRune(a, 0) {
			return errors.New("NUL byte in an argument")
		}
	}
	if total > MaxExecArgBytes {
		return errors.New("arguments too long")
	}
	if r.Dir != "" && r.Dir[0] != '/' {
		return errors.New("dir must be absolute")
	}
	for _, e := range r.Env {
		k, _, ok := strings.Cut(e, "=")
		if !ok || k == "" {
			return fmt.Errorf("bad environment entry %q", e)
		}
	}
	return nil
}
