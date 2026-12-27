package packaging

import (
	"bufio"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// In a Debian VM, ssh reaches a site through the proxy of the agent.
func TestDebianSSHProxy(t *testing.T) {
	script, err := os.ReadFile("../images/debian/tree/usr/libexec/scuro-ssh-proxy")
	if err != nil {
		t.Fatal(err)
	}
	config, err := os.ReadFile("../images/debian/tree/etc/ssh/ssh_config.d/50-scuro.conf")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(config), "ProxyCommand /usr/libexec/scuro-ssh-proxy %h %p\n") {
		t.Errorf("ssh does not use the script:\n%s", config)
	}
	perl, err := exec.LookPath("perl")
	if err != nil {
		t.Skip("no perl")
	}
	for _, c := range []struct{ host, answer, request, out, errText string }{
		{"git.example.org", "HTTP/1.1 200 Connection Established\r\n\r\n", "CONNECT git.example.org:22 HTTP/1.1", "server first\ngot hello\n", ""},
		{"2001:db8::1", "HTTP/1.1 200 OK\r\nX: y\r\n\r\n", "CONNECT [2001:db8::1]:22 HTTP/1.1", "server first\ngot hello\n", ""},
		{"git.example.org", "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", "CONNECT git.example.org:22 HTTP/1.1", "", "scuro: No connection to git.example.org port 22."},
	} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		_, port, _ := net.SplitHostPort(l.Addr().String())
		request := make(chan string, 1)
		go func() {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			r := bufio.NewReader(conn)
			first, _ := r.ReadString('\n')
			request <- strings.TrimSpace(first)
			for line := first; strings.TrimSpace(line) != ""; {
				if line, err = r.ReadString('\n'); err != nil {
					return
				}
			}
			// The server's first bytes can come together with the answer.
			io.WriteString(conn, c.answer)
			if c.out == "" {
				return
			}
			io.WriteString(conn, "server first\n")
			line, _ := r.ReadString('\n')
			io.WriteString(conn, "got "+line)
		}()
		cmd := exec.Command(perl, "-e", strings.Replace(string(script), "3128", port, 1), c.host, "22")
		in, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		var errText strings.Builder
		cmd.Stderr = &errText
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		io.WriteString(in, "hello\n")
		// The output ends when the server ends the connection, with the input still open.
		out, _ := io.ReadAll(stdout)
		in.Close()
		err = cmd.Wait()
		if got := <-request; got != c.request {
			t.Errorf("request %q, want %q", got, c.request)
		}
		if string(out) != c.out || (err != nil) != (c.errText != "") || !strings.HasPrefix(errText.String(), c.errText) {
			t.Errorf("%s: out %q, error %v, %q", c.answer, out, err, errText.String())
		}
	}
}

// startSSHProxy runs the script against a proxy that accepts, and gives both ends.
func startSSHProxy(t *testing.T) (cmd *exec.Cmd, in io.WriteCloser, out io.Reader, conn *net.TCPConn, r *bufio.Reader) {
	t.Helper()
	perl, err := exec.LookPath("perl")
	if err != nil {
		t.Skip("no perl")
	}
	script, err := os.ReadFile("../images/debian/tree/usr/libexec/scuro-ssh-proxy")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	cmd = exec.Command(perl, "-e", strings.NewReplacer("3128", port, "$drain_limit  = 30", "$drain_limit  = 1").Replace(string(script)), "git.example.org", "22")
	// A group of its own shows if a process stays.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if in, err = cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if out, err = cmd.StdoutPipe(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) })
	l.(*net.TCPListener).SetDeadline(time.Now().Add(20 * time.Second))
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(20 * time.Second))
	r = bufio.NewReader(c)
	for line := "x"; strings.TrimSpace(line) != ""; {
		if line, err = r.ReadString('\n'); err != nil {
			t.Fatal(err)
		}
	}
	io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
	return cmd, in, out, c.(*net.TCPConn), r
}

// noProcess waits until each process of the script has ended.
func noProcess(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	for range 100 {
		if syscall.Kill(-cmd.Process.Pid, 0) == syscall.ESRCH {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Error("a process of the script stays")
}

func TestDebianSSHProxyEnds(t *testing.T) {
	t.Run("ssh ends first", func(t *testing.T) {
		cmd, in, out, conn, r := startSSHProxy(t)
		io.WriteString(in, "last words")
		in.Close()
		// The server sees the end, and its last answer still arrives.
		if got, err := io.ReadAll(r); err != nil || string(got) != "last words" {
			t.Fatalf("server got %q, %v", got, err)
		}
		io.WriteString(conn, "goodbye")
		conn.CloseWrite()
		if got, _ := io.ReadAll(out); string(got) != "goodbye" {
			t.Errorf("ssh got %q", got)
		}
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
		noProcess(t, cmd)
	})
	t.Run("the server never ends", func(t *testing.T) {
		cmd, in, out, _, _ := startSSHProxy(t)
		in.Close()
		io.ReadAll(out)
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
		noProcess(t, cmd)
	})
	t.Run("stopped while idle", func(t *testing.T) {
		cmd, _, out, _, r := startSSHProxy(t)
		time.Sleep(200 * time.Millisecond)
		cmd.Process.Signal(syscall.SIGTERM)
		io.ReadAll(out)
		if err := cmd.Wait(); err == nil {
			t.Error("no error after a signal")
		}
		if _, err := r.ReadByte(); err != io.EOF {
			t.Errorf("the connection stays: %v", err)
		}
		noProcess(t, cmd)
	})
	t.Run("much data in both directions", func(t *testing.T) {
		cmd, in, out, conn, r := startSSHProxy(t)
		const size = 8 << 20
		go func() { in.Write(make([]byte, size)); in.Close() }()
		go func() { conn.Write(make([]byte, size)); conn.CloseWrite() }()
		up := make(chan int64, 1)
		go func() { n, _ := io.Copy(io.Discard, io.LimitReader(r, size)); up <- n }()
		if n := <-up; n != size {
			t.Errorf("the server got %d bytes", n)
		}
		if n, _ := io.Copy(io.Discard, out); n != size {
			t.Errorf("ssh got %d bytes", n)
		}
		cmd.Wait()
		noProcess(t, cmd)
	})
}
