package cli

import (
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"scuro/internal/proto"
	"scuro/internal/pty"
)

// guestProgram is a command in a VM that has a terminal there, for a screen.
type guestProgram struct {
	conn net.Conn
	out  proto.ExecFrameReader
	rest []byte // output that was not read yet
	exit int
	err  error

	mu sync.Mutex
	in proto.ExecFrameWriter
}

func startShell(socket, name, instance string, command []string, cols, rows int) (*guestProgram, error) {
	req := &proto.ExecRequest{
		Kind: proto.ExecTTY, Argv: command, Env: screenEnv(), Size: &proto.ExecSize{Cols: uint16(cols), Rows: uint16(rows)},
	}
	if err := req.Validate(); err != nil {
		return nil, err
	}
	conn, err := dialExecInstance(socket, name, req, instance)
	if err != nil {
		return nil, err
	}
	return &guestProgram{conn: conn, out: proto.ExecFrameReader{R: conn}, in: proto.ExecFrameWriter{W: conn}}, nil
}

func (p *guestProgram) Read(b []byte) (int, error) {
	for len(p.rest) == 0 {
		ch, data, err := p.out.ReadFrame()
		switch {
		case err != nil:
			p.err = errors.New("the connection to the VM ended. Scuro cannot tell if the program in this terminal finished")
			return 0, io.EOF
		case ch == proto.ExecStdout || ch == proto.ExecStderr:
			p.rest = data
		case ch == proto.ExecExit:
			var status int32
			if status, p.err = proto.ParseExecStatus(data); p.err == nil {
				p.exit = exitStatus(status)
			}
			return 0, io.EOF
		}
	}
	n := copy(b, p.rest)
	p.rest = p.rest[n:]
	return n, nil
}

func (p *guestProgram) Write(b []byte) (n int, err error) {
	for n < len(b) && err == nil {
		part := b[n:min(len(b), n+proto.MaxExecChunk)]
		if err = p.send(proto.ExecStdin, part); err == nil {
			n += len(part)
		}
	}
	return n, err
}

func (p *guestProgram) Resize(cols, rows int) error {
	return p.send(proto.ExecResize, proto.ExecSize{Cols: uint16(cols), Rows: uint16(rows)}.Payload())
}

func (p *guestProgram) send(ch byte, data []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.in.WriteFrame(ch, data)
}

func (p *guestProgram) Wait() (int, error) {
	p.conn.Close()
	return p.exit, p.err
}

func (p *guestProgram) Close() error { return p.conn.Close() }

// hostProgram is a command on this host in a terminal of its own.
type hostProgram struct {
	*os.File // the side of the terminal that a person has
	cmd      *exec.Cmd
	ended    chan struct{}
}

// startSSH logs in to this boot of the VM with scuro ssh.
func startSSH(name, instance string, cols, rows int) (*hostProgram, error) {
	self, err := osExecutable()
	if err != nil {
		return nil, err
	}
	argv := []string{"ssh"}
	if instance != "" {
		argv = append(argv, "-instance", instance)
	}
	cmd := exec.Command(self, append(argv, "@"+name)...)
	cmd.Env = append(withoutEnv(os.Environ(), "TERM", "COLORTERM"), append(screenEnv(), embeddedTerminal+"=1")...)
	return startHostProgram(cmd, cols, rows)
}

func startHostProgram(cmd *exec.Cmd, cols, rows int) (*hostProgram, error) {
	master, slave, err := pty.Open(uint16(cols), uint16(rows))
	if err != nil {
		return nil, err
	}
	defer slave.Close()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		master.Close()
		return nil, err
	}
	return &hostProgram{master, cmd, make(chan struct{})}, nil
}

// Read reports any error as the end: a terminal that no program has open fails.
func (p *hostProgram) Read(b []byte) (int, error) {
	n, err := p.File.Read(b)
	if err != nil {
		err = io.EOF
	}
	return n, err
}

func (p *hostProgram) Resize(cols, rows int) error {
	return pty.Resize(p.File, uint16(cols), uint16(rows))
}

func (p *hostProgram) Wait() (int, error) {
	err := p.cmd.Wait()
	close(p.ended)
	p.File.Close()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return 0, err
	}
	if code := p.cmd.ProcessState.ExitCode(); code >= 0 {
		return code, nil
	}
	return 0, errors.New("the program was stopped")
}

// Close closes the terminal, which tells its programs to end. Then it stops them.
func (p *hostProgram) Close() error {
	err := p.File.Close()
	select {
	case <-p.ended:
	case <-time.After(2 * time.Second):
		p.cmd.Process.Kill()
	}
	return err
}
