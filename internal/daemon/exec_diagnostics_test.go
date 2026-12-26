package daemon

import (
	"net"
	"strings"
	"testing"
	"time"

	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

// Use the daemon's real framed reply, with the guest reply supplied by the test.
func readCheckReply(t *testing.T, d *Daemon, instance string) helperipc.Response {
	t.Helper()
	client, server := unixPair(t)
	client.SetDeadline(time.Now().Add(3 * time.Second))
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.exec(server, 1000, helperipc.Request{Op: helperipc.OpExec, Name: "demo", ExpectedInstance: instance, Exec: &proto.ExecRequest{Kind: proto.ExecCheck}})
	}()
	var r helperipc.Response
	if err := proto.ReadMax(client, TypeResponse, &r, helperipc.MaxFrame); err != nil {
		t.Fatal(err)
	}
	<-done
	return r
}

func TestCheckProbeRejectionReasons(t *testing.T) {
	d, _ := newLife(t)
	vm := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"})).VMs[0]
	check := func(message string) helperipc.Response {
		d.Exec = func(_ net.Conn, _, _ string, _ proto.ExecRequest, reply func(string, string) error) {
			reply(proto.CodeBadRequest, message)
		}
		return readCheckReply(t, d, vm.Instance)
	}
	legacy := check(`unknown kind "check"`)
	invalid := check("exec check accepts no workload arguments")
	if legacy.Error == "" || invalid.Error == "" {
		t.Fatal("a refusal became ready")
	}
	if legacy.Error == invalid.Error && legacy.ExecCode == invalid.ExecCode {
		t.Errorf("unsupported probe and invalid request collapsed to %q (%s)", legacy.Error, legacy.ExecCode)
	}
	if strings.Contains(strings.ToLower(invalid.Error), "rebuild") {
		t.Errorf("invalid request triggered rebuild advice: %s", invalid.Error)
	}
}

func TestCheckStoppedVersusReplacement(t *testing.T) {
	check := func(op string) helperipc.Response {
		d, _ := newLife(t)
		vm := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"})).VMs[0]
		must(t, d.DoAs(1000, helperipc.Request{Op: op, Name: "demo"}))
		d.Exec = func(_ net.Conn, _, _ string, _ proto.ExecRequest, reply func(string, string) error) {
			t.Error("stale check reached the router")
			reply(proto.CodeDenied, "")
		}
		return readCheckReply(t, d, vm.Instance)
	}
	stopped, changed := check(helperipc.OpStop), check(helperipc.OpRestart)
	if stopped.Error == "" || changed.Error == "" {
		t.Fatal("a stale check became ready")
	}
	if stopped.Error == changed.Error && stopped.ExecCode == changed.ExecCode {
		t.Errorf("stopped boot and replacement collapsed to %q (%s)", stopped.Error, stopped.ExecCode)
	}
}
