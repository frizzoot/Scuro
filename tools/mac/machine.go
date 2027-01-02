//go:build unix

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"scuro/internal/vsock"
)

// setup is the first line for scuro-vz. See scuro-vz/main.swift for the exchange.
type setup struct {
	Kernel      string   `json:"kernel"`
	CommandLine string   `json:"command_line"`
	Console     string   `json:"console"`
	CPUs        int      `json:"cpus"`
	MemoryMiB   int      `json:"memory_mib"`
	Disks       []disk   `json:"disks"`
	Ports       []uint32 `json:"ports"`
}

type disk struct {
	Path     string `json:"path"`
	Serial   string `json:"serial"`
	ReadOnly bool   `json:"read_only"`
}

type request struct {
	ID   int    `json:"id"`
	Op   string `json:"op"`
	Port uint32 `json:"port,omitempty"`
}

type message struct {
	ID    int    `json:"id"`
	Event string `json:"event"`
	Port  uint32 `json:"port"`
	Error string `json:"error"`
	FD    int    `json:"fd"` // number of the descriptor that came with it, or 0

	file *os.File
}

// hypervisor is the vsock.Host of a Mac. The framework gives all guests the same
// CID. So each VM gets a number here, and a connection has the number of the
// scuro-vz process that passed it on. Nothing of it comes from the guest.
type hypervisor struct {
	mu        sync.Mutex
	last      uint32
	machines  map[uint32]*machine
	listeners map[uint32]*listener
}

var _ vsock.Host = (*hypervisor)(nil)

func newHypervisor() *hypervisor {
	return &hypervisor{last: vsock.CIDHost, machines: map[uint32]*machine{}, listeners: map[uint32]*listener{}}
}

// machine is one VM and the scuro-vz process that runs it.
type machine struct {
	h       *hypervisor
	cid     uint32
	cmd     *exec.Cmd
	control *net.UnixConn
	files   []*os.File // passed, and not yet used by a message

	mu      sync.Mutex
	id      int
	waiting map[int]chan message

	started chan struct{} // closed when the VM runs
	ended   chan struct{} // closed when scuro-vz has ended, after err is set
	err     error         // why the VM ended, or nil when the guest stopped it
}

// start runs a VM. ready is called with its number before the guest can connect.
func (h *hypervisor) start(program string, s setup, ready func(cid uint32)) (*machine, error) {
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return nil, err
	}
	syscall.CloseOnExec(pair[0])
	syscall.CloseOnExec(pair[1])
	theirs := os.NewFile(uintptr(pair[1]), "control")
	ours := os.NewFile(uintptr(pair[0]), "control")
	conn, err := net.FileConn(ours)
	ours.Close()
	if err != nil {
		theirs.Close()
		return nil, err
	}
	h.mu.Lock()
	h.last++
	m := &machine{h: h, cid: h.last, control: conn.(*net.UnixConn), cmd: exec.Command(program),
		waiting: map[int]chan message{}, started: make(chan struct{}), ended: make(chan struct{})}
	h.machines[m.cid] = m
	h.mu.Unlock()
	ready(m.cid)
	m.cmd.ExtraFiles = []*os.File{theirs}
	m.cmd.Stderr = os.Stderr
	err = m.cmd.Start()
	theirs.Close() // only then the end of scuro-vz ends the exchange
	if err != nil {
		m.remove()
		return nil, err
	}
	go m.read()
	if err := json.NewEncoder(m.control).Encode(s); err != nil {
		m.kill()
		return nil, err
	}
	select {
	case <-m.started:
		return m, nil
	case <-m.ended:
		return nil, fmt.Errorf("the VM did not start: %w", m.err)
	case <-time.After(time.Minute):
		m.kill()
		return nil, errors.New("the VM did not start in one minute")
	}
}

func (m *machine) remove() {
	m.h.mu.Lock()
	delete(m.h.machines, m.cid)
	m.h.mu.Unlock()
	m.control.Close()
}

// read takes the messages of scuro-vz until it ends.
func (m *machine) read() {
	stopped, reason := false, ""
	lines := bufio.NewReader(readerFunc(m.receive))
	for {
		line, err := lines.ReadBytes('\n')
		if err != nil {
			break
		}
		var msg message
		if json.Unmarshal(line, &msg) != nil {
			reason = "scuro-vz sent a message that is not valid"
			m.cmd.Process.Kill()
			break
		}
		if msg.FD != 0 {
			if len(m.files) == 0 {
				reason = "scuro-vz sent no descriptor with a connection"
				m.cmd.Process.Kill()
				break
			}
			msg.file, m.files = m.files[0], m.files[1:]
			m.mu.Lock()
			m.send(request{ID: msg.FD, Op: "received"}) // an error also ends the reading
			m.mu.Unlock()
		}
		switch {
		case msg.ID != 0:
			m.mu.Lock()
			wait := m.waiting[msg.ID]
			delete(m.waiting, msg.ID)
			m.mu.Unlock()
			if wait != nil {
				wait <- msg
			} else if msg.file != nil {
				msg.file.Close()
			}
		case msg.Event == "started":
			close(m.started)
		case msg.Event == "accepted" && msg.file != nil:
			m.h.deliver(msg.Port, &conn{File: msg.file, cid: m.cid, port: msg.Port})
		case msg.Event == "stopped":
			stopped, reason = true, msg.Error
		}
	}
	err := m.cmd.Wait()
	m.remove()
	for _, f := range m.files {
		f.Close()
	}
	switch {
	case reason != "":
		m.err = errors.New(reason)
	case !stopped:
		m.err = fmt.Errorf("scuro-vz ended: %w", errors.Join(err, io.ErrUnexpectedEOF))
	}
	m.mu.Lock()
	m.waiting = nil
	m.mu.Unlock()
	close(m.ended)
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

// receive reads from the control socket and keeps the descriptors that arrive. A
// descriptor never arrives after the first byte of its message.
func (m *machine) receive(p []byte) (int, error) {
	oob := make([]byte, syscall.CmsgSpace(4*8))
	n, oobn, _, _, err := m.control.ReadMsgUnix(p, oob)
	messages, perr := syscall.ParseSocketControlMessage(oob[:oobn])
	for _, scm := range messages {
		fds, rerr := syscall.ParseUnixRights(&scm)
		perr = errors.Join(perr, rerr)
		for _, fd := range fds {
			syscall.CloseOnExec(fd)
			syscall.SetNonblock(fd, true) // so that deadlines work
			m.files = append(m.files, os.NewFile(uintptr(fd), "vsock"))
		}
	}
	if err == nil && n == 0 {
		err = io.EOF
	}
	return n, errors.Join(err, perr)
}

// send needs m.mu, so that requests do not mix.
func (m *machine) send(r request) error {
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = m.control.Write(append(line, '\n'))
	return err
}

// ask sends one request and waits for its answer.
func (m *machine) ask(op string, port uint32, timeout time.Duration) (message, error) {
	answer := make(chan message, 1)
	m.mu.Lock()
	if m.waiting == nil {
		m.mu.Unlock()
		return message{}, errors.New("the VM has ended")
	}
	m.id++
	id := m.id
	m.waiting[id] = answer
	err := m.send(request{ID: id, Op: op, Port: port})
	m.mu.Unlock()
	if err != nil {
		return message{}, err
	}
	select {
	case msg := <-answer:
		if msg.Error != "" {
			return msg, errors.New(msg.Error)
		}
		return msg, nil
	case <-m.ended:
		return message{}, errors.New("the VM has ended")
	case <-time.After(timeout):
		m.mu.Lock()
		delete(m.waiting, id)
		m.mu.Unlock()
		select { // an answer that came at the last moment
		case msg := <-answer:
			if msg.file != nil {
				msg.file.Close()
			}
		default:
		}
		return message{}, fmt.Errorf("no answer to %s in %v", op, timeout)
	}
}

// kill ends scuro-vz at once, as a crash does, and waits for it.
func (m *machine) kill() {
	m.cmd.Process.Kill()
	<-m.ended
}

// wait tells how the VM ended.
func (m *machine) wait(timeout time.Duration) error {
	select {
	case <-m.ended:
		return m.err
	case <-time.After(timeout):
		return fmt.Errorf("the VM still runs after %v", timeout)
	}
}

func (h *hypervisor) deliver(port uint32, c net.Conn) {
	h.mu.Lock()
	l := h.listeners[port]
	h.mu.Unlock()
	if l != nil {
		select {
		case l.conns <- c:
			return
		case <-l.closed:
		}
	}
	c.Close()
}

func (h *hypervisor) Listen(port uint32) (net.Listener, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.listeners[port] != nil {
		return nil, syscall.EADDRINUSE
	}
	l := &listener{h: h, port: port, conns: make(chan net.Conn), closed: make(chan struct{})}
	h.listeners[port] = l
	return l, nil
}

func (h *hypervisor) Dial(cid, port uint32, timeout time.Duration) (net.Conn, error) {
	h.mu.Lock()
	m := h.machines[cid]
	h.mu.Unlock()
	if m == nil {
		return nil, syscall.ENODEV
	}
	msg, err := m.ask("connect", port, timeout)
	if err != nil {
		return nil, err
	}
	if msg.file == nil {
		return nil, errors.New("scuro-vz sent no connection")
	}
	return &conn{File: msg.file, cid: cid, port: port}, nil
}

func (h *hypervisor) PeerCID(c net.Conn) (uint32, bool) {
	v, ok := c.(*conn)
	if !ok {
		return 0, false
	}
	return v.cid, true
}

type listener struct {
	h      *hypervisor
	port   uint32
	conns  chan net.Conn
	once   sync.Once
	closed chan struct{}
}

func (l *listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *listener) Close() error {
	l.once.Do(func() {
		close(l.closed)
		l.h.mu.Lock()
		delete(l.h.listeners, l.port)
		l.h.mu.Unlock()
	})
	return nil
}

func (l *listener) Addr() net.Addr { return vsock.Addr{CID: vsock.CIDHost, Port: l.port} }

// conn is a connection of the guest with the number cid.
type conn struct {
	*os.File
	cid, port uint32
}

func (c *conn) LocalAddr() net.Addr  { return vsock.Addr{CID: vsock.CIDHost, Port: c.port} }
func (c *conn) RemoteAddr() net.Addr { return vsock.Addr{CID: c.cid, Port: c.port} }

// CloseWrite ends the sending side, so that the guest sees the end.
func (c *conn) CloseWrite() error {
	raw, err := c.SyscallConn()
	if err != nil {
		return err
	}
	var end error
	err = raw.Control(func(fd uintptr) { end = syscall.Shutdown(int(fd), syscall.SHUT_WR) })
	return errors.Join(err, end)
}

// run starts program with args and returns its output without the line end.
func run(program string, args ...string) (string, error) {
	out, err := exec.Command(program, args...).Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		err = fmt.Errorf("%w: %s", err, bytes.TrimSpace(exit.Stderr))
	}
	return string(bytes.TrimSpace(out)), err
}
