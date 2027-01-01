package router

import (
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"scuro/internal/policy"
	"scuro/internal/proto"
)

const execPolicy = `{"version":1,"name":"%s","image":{"min_tier":"native"},
 "resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},
 "network":{%s}}`

func execVM(t *testing.T, name string, hostExec bool) *VM {
	t.Helper()
	net := ``
	if hostExec {
		net = `"host_exec":true`
	}
	return &VM{Name: name, CID: 7, Policy: mustPolicy(t, fmt.Sprintf(execPolicy, name, net))}
}

func TestServeHostExec(t *testing.T) {
	h := newHarness(t)
	h.vms["on"] = execVM(t, "on", true)
	h.vms["off"] = execVM(t, "off", false)
	var gotReq *proto.ExecRequest
	var gotFrom string
	refuse := false
	h.r.DialVM = func(ctx context.Context, cid uint32) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			var hdr proto.InboundHeader
			if err := proto.Read(b, proto.TypeInboundHeader, &hdr); err != nil {
				return
			}
			gotReq, gotFrom = hdr.Exec, hdr.From
			if refuse {
				proto.Write(b, proto.TypeExecReply, proto.ConnectReply{Code: proto.CodeConnectFailed, Message: "no workload"})
				return
			}
			proto.Write(b, proto.TypeExecReply, proto.ConnectReply{Code: proto.CodeOK})
			for { // echo stdin as stdout, then exit 7 on EOF
				ch, data, err := proto.ReadExecFrame(b)
				if err != nil {
					return
				}
				switch ch {
				case proto.ExecStdin:
					proto.WriteExecFrame(b, proto.ExecStdout, data)
				case proto.ExecStdinEOF:
					proto.WriteExecFrame(b, proto.ExecExit, proto.ExecStatus(7))
					return
				}
			}
		}()
		return a, nil
	}
	serve := func(name string, req proto.ExecRequest) (string, string, net.Conn) {
		client, server := net.Pipe()
		type r struct{ code, msg string }
		got := make(chan r, 1)
		go func() {
			defer server.Close()
			h.r.ServeHostExec(server, name, "", req, func(c, m string) error { got <- r{c, m}; return nil })
		}()
		select {
		case x := <-got:
			return x.code, x.msg, client
		case <-time.After(3 * time.Second):
			t.Fatal("no reply")
			return "", "", nil
		}
	}
	run := proto.ExecRequest{Argv: []string{"/bin/true"}}

	for _, req := range []proto.ExecRequest{run, {Kind: proto.ExecCheck}} {
		c, m, cl := serve("off", req)
		cl.Close()
		if c != proto.CodeDenied || m != proto.MsgHostExecOff {
			t.Errorf("host_exec off: got %s %q", c, m)
		}
	}
	if c, _, cl := serve("nope", run); c != proto.CodeDenied {
		t.Errorf("unknown vm: got %s", c)
		cl.Close()
	}
	if c, _, cl := serve("on", proto.ExecRequest{}); c != proto.CodeBadRequest {
		t.Errorf("empty request: got %s", c)
		cl.Close()
	}
	refuse = true
	if c, m, cl := serve("on", run); c != proto.CodeConnectFailed || m != "no workload" {
		t.Errorf("agent refusal not passed on: %s %q", c, m)
		cl.Close()
	}
	refuse = false

	code, _, cl := serve("on", run)
	if code != proto.CodeOK {
		t.Fatalf("got %s", code)
	}
	defer cl.Close()
	cl.SetDeadline(time.Now().Add(3 * time.Second))
	if gotFrom != policy.PeerHost || gotReq == nil || gotReq.Argv[0] != "/bin/true" {
		t.Fatalf("agent saw from=%q req=%+v", gotFrom, gotReq)
	}
	proto.WriteExecFrame(cl, proto.ExecStdin, []byte("hi"))
	proto.WriteExecFrame(cl, proto.ExecStdinEOF, nil)
	ch, data, err := proto.ReadExecFrame(cl)
	if err != nil || ch != proto.ExecStdout || string(data) != "hi" {
		t.Fatalf("got %d %q %v", ch, data, err)
	}
	ch, data, err = proto.ReadExecFrame(cl)
	if st, _ := proto.ParseExecStatus(data); err != nil || ch != proto.ExecExit || st != 7 {
		t.Fatalf("got %d %v %v", ch, data, err)
	}
}

func TestRevalidateClosesExecWhenHostExecRemoved(t *testing.T) {
	h := newHarness(t)
	vm := execVM(t, "on", true)
	h.vms["on"] = vm
	h.r.DialVM = func(ctx context.Context, cid uint32) (net.Conn, error) {
		a, b := net.Pipe()
		go func() {
			var hdr proto.InboundHeader
			if proto.Read(b, proto.TypeInboundHeader, &hdr) != nil {
				return
			}
			proto.Write(b, proto.TypeExecReply, proto.ConnectReply{Code: proto.CodeOK})
			io.Copy(io.Discard, b)
			b.Close()
		}()
		return a, nil
	}
	client, server := net.Pipe()
	defer client.Close()
	ok := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		defer server.Close()
		h.r.ServeHostExec(server, "on", "", proto.ExecRequest{Argv: []string{"/bin/sleep"}}, func(c, m string) error {
			if c == proto.CodeOK {
				close(ok)
			}
			return nil
		})
	}()
	select {
	case <-ok:
	case <-time.After(3 * time.Second):
		t.Fatal("not open")
	}
	vm.ApplyPolicy(mustPolicy(t, fmt.Sprintf(execPolicy, "on", "")))
	if n := h.r.Revalidate(); n != 1 {
		t.Fatalf("closed %d streams, want 1", n)
	}
	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		t.Fatal("the session stayed open after host_exec was removed")
	}
}

func TestHostExecReadinessAcrossGuestVersions(t *testing.T) {
	const legacy = `unknown kind "check"`
	for _, tc := range []struct{ name, kind, code, message, want string }{
		{"current", proto.ExecCheck, proto.CodeOK, "", proto.CodeOK},
		{"legacy", proto.ExecCheck, proto.CodeBadRequest, legacy, proto.CodeBadRequest},
		{"starting", proto.ExecCheck, proto.CodeConnectFailed, "this VM has no workload to run commands as", proto.CodeConnectFailed},
		{"denied", proto.ExecCheck, proto.CodeDenied, legacy, proto.CodeDenied},
		{"other", proto.ExecCheck, proto.CodeBadRequest, legacy + " extra", proto.CodeBadRequest},
		{"command", proto.ExecRun, proto.CodeBadRequest, legacy, proto.CodeBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.vms["box"] = execVM(t, "box", true)
			h.vms["box"].Instance = "boot"
			h.r.DialVM = func(context.Context, uint32) (net.Conn, error) {
				a, b := net.Pipe()
				go func() {
					defer b.Close()
					var hdr proto.InboundHeader
					if proto.Read(b, proto.TypeInboundHeader, &hdr) != nil || hdr.Exec == nil || hdr.Exec.Kind != tc.kind {
						return
					}
					proto.Write(b, proto.TypeExecReply, proto.ConnectReply{Code: tc.code, Message: tc.message})
				}()
				return a, nil
			}
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			req := proto.ExecRequest{Kind: tc.kind}
			if tc.kind == proto.ExecRun {
				req.Argv = []string{"true"}
			}
			var code, msg string
			h.r.ServeHostExec(server, "box", "boot", req, func(c, m string) error { code, msg = c, m; return nil })
			wantMsg := tc.message
			if tc.want == proto.CodeOK {
				wantMsg = ""
			}
			if code != tc.want || msg != wantMsg {
				t.Fatalf("got %s %q, want %s %q", code, msg, tc.want, wantMsg)
			}
		})
	}
}

// An agent from before terminals cannot read the request. Nothing runs, and the
// caller learns that the image is too old. Another lost connection stays an
// error of the connection.
func TestTerminalNeedsACurrentAgent(t *testing.T) {
	type oldRequest struct {
		Kind      string   `json:"kind,omitempty"`
		Argv      []string `json:"argv,omitempty"`
		Dir       string   `json:"dir,omitempty"`
		Env       []string `json:"env,omitempty"`
		Path      string   `json:"path,omitempty"`
		Recursive bool     `json:"recursive,omitempty"`
	}
	size := &proto.ExecSize{Cols: 80, Rows: 24}
	for _, tc := range []struct {
		name string
		req  proto.ExecRequest
		read bool // whether the old agent can read the request
		want string
	}{
		{"terminal", proto.ExecRequest{Kind: proto.ExecTTY, Argv: []string{"sh"}, Size: size}, false, proto.CodeUnsupported},
		{"check", proto.ExecRequest{Kind: proto.ExecCheck, Size: size}, false, proto.CodeUnsupported},
		{"command", proto.ExecRequest{Argv: []string{"sh"}}, true, proto.CodeConnectFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.vms["box"] = execVM(t, "box", true)
			read := make(chan bool, 1)
			h.r.DialVM = func(context.Context, uint32) (net.Conn, error) {
				a, b := net.Pipe()
				go func() {
					defer b.Close()
					var hdr struct {
						From string      `json:"from"`
						Port int         `json:"port"`
						Exec *oldRequest `json:"exec"`
					}
					read <- proto.Read(b, proto.TypeInboundHeader, &hdr) == nil
				}()
				return a, nil
			}
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			var code string
			h.r.ServeHostExec(server, "box", "", tc.req, func(c, _ string) error { code = c; return nil })
			if got := <-read; got != tc.read || code != tc.want {
				t.Errorf("the agent read it: %v, the reply is %q, want %v and %q", got, code, tc.read, tc.want)
			}
		})
	}
}
