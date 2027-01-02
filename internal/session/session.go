// Package session runs commands of Scuro for a program at the other end of one
// connection, such as Scuro Desktop over SSH. It gives that program nothing that
// its account cannot do without it: each command is a new process of the same
// program, with its own checks.
package session

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
)

const (
	// maxRequest is the longest line of a request, with its line end. A policy or a
	// spec file fits.
	maxRequest = 2 << 20
	// maxOpen is how many commands can run, and how many files and directories can
	// exist, at the same time.
	maxOpen = 32
)

// stopWait is how long a command can go on after the client is gone. A copy that
// is cancelled removes the file that it was writing. Tests make it shorter.
var stopWait = 15 * time.Second

// Schema is the version of the records.
const Schema = 1

// Request is one line of the client. Run starts a command with this ID, File makes
// a file and Directory makes an empty directory. Data, Close and Kill act on what has this ID.
type Request struct {
	ID   int64    `json:"id"`
	Run  []string `json:"run,omitempty"`
	File *File    `json:"file,omitempty"`
	// Folder is for a copy: Unpack fills it, and Pack sends it.
	Folder bool `json:"folder,omitempty"`
	// Input keeps the standard input of the command open until Close. Without it
	// the command has an empty standard input.
	Input bool `json:"input,omitempty"`
	// Keep lets the command finish when the connection ends. Use it for a command
	// that changes something. A file with it also outlives the session.
	Keep bool `json:"keep,omitempty"`
	// Data is for the standard input of a command with Input.
	Data []byte `json:"data,omitempty"`
	// Close closes the standard input of a command, or deletes a file or a directory.
	Close bool `json:"close,omitempty"`
	Kill  bool `json:"kill,omitempty"`
}

// File is a file for a command of this session, which reads it by its path. Only
// the account can read it. It exists until Close or the end of the session, and with
// Keep until the command that reads it has ended.
type File struct {
	Name string `json:"name"` // its last part is the name of the file
	Data []byte `json:"data"`
}

// The kinds of Record.
const (
	Ready  = "ready"  // the first one: the account of this session
	Output = "output" // a part of what a command printed
	Stored = "stored" // a file or a directory is there
	End    = "end"    // a command ended, a file or a directory is gone, or there was none. The ID is free again
)

// Record is one line for the client.
type Record struct {
	Schema int    `json:"schema_version"`
	Kind   string `json:"record"`

	User string `json:"user,omitempty"` // with Ready
	UID  *int   `json:"uid,omitempty"`

	ID     int64  `json:"id,omitempty"`   // with all others
	Path   string `json:"path,omitempty"` // with Stored
	Stdout []byte `json:"stdout,omitempty"`
	Stderr []byte `json:"stderr,omitempty"`
	// Exit is the exit status, or -1 after a signal. It is absent when the command
	// did not start, and Error then says why.
	Exit  *int   `json:"exit,omitempty"`
	Error string `json:"error,omitempty"`
}

// ErrProtocol is a request that the client cannot have meant.
var ErrProtocol = errors.New("the request is not valid")

// Serve runs the commands that the client asks for, as arguments of program. It
// returns when the client closes in, or ctx ends, and the last command has ended.
func Serve(ctx context.Context, program, user string, uid int, places Places, in io.Reader, out io.Writer) error {
	s := &server{program: program, places: places, out: json.NewEncoder(out), running: map[int64]*command{}, stored: map[int64]string{}, kept: map[int64]string{}}
	s.send(Record{Kind: Ready, User: user, UID: &uid})
	places.sweep()
	ended := make(chan error, 1)
	go func() { ended <- s.read(in) }()
	var err error
	select {
	case err = <-ended:
	case <-ctx.Done():
	}
	s.hangUp()
	s.all.Wait()
	s.mu.Lock() // read can still go on
	defer s.mu.Unlock()
	for _, at := range s.stored { // a command that was kept can have needed one
		os.RemoveAll(at)
	}
	return err
}

// Places are where a session keeps files and directories. "" is the usual place for
// temporary files.
type Places struct {
	Files   string // small, and best in memory
	Folders string // as large as what the user copies
	Kept    string // for files with Keep. It must stay when the account logs out
}

type server struct {
	program string
	places  Places
	all     sync.WaitGroup

	writing sync.Mutex // for out, so that a record stays in one piece
	out     *json.Encoder

	mu      sync.Mutex
	over    bool // the client is gone
	running map[int64]*command
	stored  map[int64]string // the private directory with the file, or the directory itself
	kept    map[int64]string // the same for a file that outlives the session
}

type command struct {
	cmd   *exec.Cmd
	input *input // nil without Input
	keep  bool
}

// send ignores an error: the client is gone, and its end of in says so.
func (s *server) send(r Record) {
	r.Schema = Schema
	s.writing.Lock()
	defer s.writing.Unlock()
	_ = s.out.Encode(r)
}

func (s *server) read(in io.Reader) error {
	lines := bufio.NewScanner(in)
	lines.Buffer(make([]byte, 0, 4<<10), maxRequest)
	for lines.Scan() {
		var q Request
		if err := json.Unmarshal(lines.Bytes(), &q); err != nil || q.ID <= 0 {
			return ErrProtocol
		}
		if q.kinds() > 0 {
			if !s.begin(q) {
				return ErrProtocol
			}
			continue
		}
		// It can have ended while the request was on its way.
		s.mu.Lock()
		c, folder := s.running[q.ID], s.stored[q.ID]+s.kept[q.ID]
		s.mu.Unlock()
		switch {
		case c != nil && q.Kill:
			s.kill(c)
		case c != nil && q.Close && c.input != nil:
			c.input.end()
		case c != nil && len(q.Data) > 0 && c.input != nil:
			if !c.input.add(q.Data) {
				s.kill(c)
			}
		case folder != "" && q.Close:
			os.RemoveAll(folder)
			s.mu.Lock()
			delete(s.stored, q.ID)
			delete(s.kept, q.ID)
			s.mu.Unlock()
			s.send(Record{Kind: End, ID: q.ID})
		}
	}
	if errors.Is(lines.Err(), bufio.ErrTooLong) {
		return ErrProtocol
	}
	return nil // the connection ended, in whatever way
}

// kinds counts what the request asks for. Only one is valid.
func (q Request) kinds() (n int) {
	for _, asked := range []bool{len(q.Run) > 0, q.File != nil, q.Folder} {
		if asked {
			n++
		}
	}
	return n
}

// begin reports false for a request that is not valid.
func (s *server) begin(q Request) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running[q.ID] != nil || s.stored[q.ID]+s.kept[q.ID] != "" || q.kinds() != 1 {
		return false
	}
	if s.over {
		return true
	}
	why := ""
	if len(q.Run) > 0 {
		why = s.start(q)
	} else {
		why = s.store(q)
	}
	if why != "" {
		s.send(Record{Kind: End, ID: q.ID, Error: why})
	}
	return true
}

// store makes a private directory, with the file in it if there is one.
func (s *server) store(q Request) string {
	place := s.places.Folders
	if q.File != nil {
		place = s.places.Files
		if name := q.File.Name; name != filepath.Base(name) || strings.HasPrefix(name, ".") || strings.ContainsFunc(name, unicode.IsControl) {
			return "The name of the file is not valid"
		}
	}
	mine, folder := s.stored, ""
	if q.File != nil && q.Keep {
		var why string
		if folder, why = s.places.keptFolder(); why != "" {
			return why
		}
		mine = s.kept
	} else if len(s.stored) >= maxOpen {
		return fmt.Sprintf("More than %d files and directories at the same time", maxOpen)
	} else {
		var err error
		if folder, err = os.MkdirTemp(place, "scuro-session-"); err != nil {
			return err.Error()
		}
	}
	at := folder
	if q.File != nil {
		at = filepath.Join(folder, q.File.Name)
		if err := os.WriteFile(at, q.File.Data, 0o600); err != nil {
			os.RemoveAll(folder)
			return err.Error()
		}
	}
	mine[q.ID] = folder
	s.send(Record{Kind: Stored, ID: q.ID, Path: at})
	return ""
}

func (s *server) start(q Request) string {
	if q.Run[0] == "session" {
		return "A session cannot start another session"
	}
	if len(s.running) >= maxOpen {
		return fmt.Sprintf("More than %d commands at the same time", maxOpen)
	}
	c := &command{cmd: exec.Command(s.program, q.Run...), keep: q.Keep}
	c.cmd.Stdout = part(func(b []byte) { s.send(Record{Kind: Output, ID: q.ID, Stdout: b}) })
	c.cmd.Stderr = part(func(b []byte) { s.send(Record{Kind: Output, ID: q.ID, Stderr: b}) })
	// A forward in the background can keep the output of its command open.
	c.cmd.WaitDelay = time.Second
	// Scuro starts other programs, such as scp. Kill ends them too.
	c.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if q.Input {
		pipe, err := c.cmd.StdinPipe()
		if err != nil {
			return err.Error()
		}
		c.input = newInput(pipe)
	}
	if err := c.cmd.Start(); err != nil {
		return err.Error()
	}
	s.running[q.ID] = c
	if c.input != nil {
		go c.input.copy()
	}
	s.all.Add(1)
	go func() {
		defer s.all.Done()
		_ = c.cmd.Wait()
		if c.input != nil {
			c.input.stop()
		}
		exit := c.cmd.ProcessState.ExitCode()
		s.mu.Lock()
		delete(s.running, q.ID)
		s.mu.Unlock()
		s.send(Record{Kind: End, ID: q.ID, Exit: &exit})
	}()
	return ""
}

// hangUp ends what has no meaning without the client.
func (s *server) hangUp() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.over = true
	for _, c := range s.running {
		if c.input != nil {
			c.input.stop()
		}
		if !c.keep {
			if c.input == nil { // the end of its input tells the others
				_ = syscall.Kill(-c.cmd.Process.Pid, syscall.SIGTERM)
			}
			time.AfterFunc(stopWait, func() { s.kill(c) })
		}
	}
}

// kill does nothing for a command that ended, because its process ID can belong
// to another program by then.
func (s *server) kill(c *command) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, running := range s.running {
		if running == c {
			_ = syscall.Kill(-c.cmd.Process.Pid, syscall.SIGKILL)
		}
	}
}

type part func([]byte)

func (p part) Write(b []byte) (int, error) {
	p(b)
	return len(b), nil
}
