package router

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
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

// An agent from before terminals cannot read a request with a size, and nothing
// runs. Only that one is too old. Any other lost reply leaves the outcome open, and
// the router never sends a command twice.
func TestLostExecReply(t *testing.T) {
	size := &proto.ExecSize{Cols: 80, Rows: 24}
	shell := proto.ExecRequest{Kind: proto.ExecTTY, Argv: []string{"sh"}, Size: size}
	check := proto.ExecRequest{Kind: proto.ExecCheck, Size: size}
	// An agent gets a connection, and says whether it replies.
	current := func(x *proto.ExecRequest) bool { return true }
	old := func(x *proto.ExecRequest) bool { return x.Size == nil }
	losesCommands := func(x *proto.ExecRequest) bool { return x.Kind == proto.ExecCheck }
	losesAll := func(*proto.ExecRequest) bool { return false }
	for _, tc := range []struct {
		name    string
		agent   func(*proto.ExecRequest) bool
		req     proto.ExecRequest
		code    string
		message string
	}{
		{"current", current, shell, proto.CodeOK, ""},
		{"old agent, terminal", old, shell, proto.CodeUnsupported, ""},
		{"old agent, check", old, check, proto.CodeUnsupported, ""},
		{"old agent, command", old, proto.ExecRequest{Argv: []string{"sh"}}, proto.CodeOK, ""},
		{"lost reply to a terminal", losesCommands, shell, proto.CodeUnconfirmed, "whether the command started. Check its effects"},
		{"lost reply to a command", losesCommands, proto.ExecRequest{Argv: []string{"sh"}}, proto.CodeUnconfirmed, "whether the command started. Check its effects"},
		{"lost reply to a copy", losesCommands, proto.ExecRequest{Kind: proto.ExecPut, Path: "/scratch"}, proto.CodeUnconfirmed, "whether the copy started. Check the files"},
		{"lost reply to a check", losesAll, check, proto.CodeConnectFailed, "that the VM takes commands"},
		{"agent is gone", losesAll, shell, proto.CodeUnconfirmed, "whether the command started"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.vms["box"] = execVM(t, "box", true)
			var mu sync.Mutex
			sent := 0
			h.r.DialVM = func(context.Context, uint32) (net.Conn, error) {
				a, b := net.Pipe()
				go func() {
					defer b.Close()
					var hdr proto.InboundHeader
					if proto.Read(b, proto.TypeInboundHeader, &hdr) != nil {
						return
					}
					if hdr.Exec.Kind != proto.ExecCheck {
						mu.Lock()
						sent++
						mu.Unlock()
					}
					if tc.agent(hdr.Exec) {
						proto.Write(b, proto.TypeExecReply, proto.ConnectReply{Code: proto.CodeOK})
					}
				}()
				return a, nil
			}
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			var code, message string
			h.r.ServeHostExec(server, "box", "", tc.req, func(c, m string) error { code, message = c, m; return nil })
			if code != tc.code || !strings.Contains(message, tc.message) {
				t.Errorf("the reply is %q %q, want %q %q", code, message, tc.code, tc.message)
			}
			mu.Lock()
			defer mu.Unlock()
			if tc.req.Kind != proto.ExecCheck && sent != 1 {
				t.Errorf("the command was sent %d times", sent)
			}
		})
	}
}

// The request with a size is not readable for an agent from before terminals, as
// TestLostExecReply expects.
func TestOldAgentRefusesASize(t *testing.T) {
	var old struct {
		From string `json:"from"`
		Port int    `json:"port"`
		Exec *struct {
			Kind      string   `json:"kind,omitempty"`
			Argv      []string `json:"argv,omitempty"`
			Dir       string   `json:"dir,omitempty"`
			Env       []string `json:"env,omitempty"`
			Path      string   `json:"path,omitempty"`
			Recursive bool     `json:"recursive,omitempty"`
		} `json:"exec"`
	}
	for _, size := range []*proto.ExecSize{nil, {Cols: 80, Rows: 24}} {
		var b bytes.Buffer
		if err := proto.Write(&b, proto.TypeInboundHeader, proto.InboundHeader{From: policy.PeerHost, Exec: &proto.ExecRequest{Kind: proto.ExecCheck, Size: size}}); err != nil {
			t.Fatal(err)
		}
		if err := proto.Read(&b, proto.TypeInboundHeader, &old); (err == nil) != (size == nil) {
			t.Errorf("a request with the size %v: %v", size, err)
		}
	}
}
