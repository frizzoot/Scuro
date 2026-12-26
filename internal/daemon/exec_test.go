package daemon

import (
	"net"
	"testing"
	"time"

	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

func TestExecRefusesAnotherOwnerBeforeOpeningTheRouter(t *testing.T) {
	d, _ := newLife(t)
	vm := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"})).VMs[0]
	d.Exec = func(net.Conn, string, string, proto.ExecRequest, func(string, string) error) {
		t.Error("another owner reached the router")
	}
	client, server := unixPair(t)
	client.SetDeadline(time.Now().Add(3 * time.Second))
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.exec(server, 2000, helperipc.Request{Op: helperipc.OpExec, Name: "demo", ExpectedInstance: vm.Instance, Exec: &proto.ExecRequest{Argv: []string{"true"}}})
	}()
	var response helperipc.Response
	if err := proto.ReadMax(client, TypeResponse, &response, helperipc.MaxFrame); err != nil || response.Error == "" {
		t.Fatalf("%+v: %v", response, err)
	}
	<-done
}
