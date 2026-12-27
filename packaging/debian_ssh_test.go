package packaging

import (
	"bufio"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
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
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash")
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
		cmd := exec.Command("bash", "-c", strings.Replace(string(script), "/dev/tcp/127.0.0.1/3128", "/dev/tcp/127.0.0.1/"+port, 1), "scuro-ssh-proxy", c.host, "22")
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
