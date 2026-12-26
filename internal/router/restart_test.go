package router

import (
	"net"
	"testing"
	"time"

	"scuro/internal/proto"
)

func askRestart(t *testing.T, h *roHarness, req proto.ConnectRequest) proto.ConnectReply {
	t.Helper()
	c, router := net.Pipe()
	go h.r.Handle(router, h.vm)
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	proto.Write(c, proto.TypeConnectRequest, req)
	var rep proto.ConnectReply
	if err := proto.Read(c, proto.TypeConnectReply, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Message != "" {
		t.Errorf("the reply to the guest carries text: %q", rep.Message)
	}
	return rep
}

func TestGuestRestartOncePerBoot(t *testing.T) {
	h := newRO(t)
	if rep := askRestart(t, h, proto.ConnectRequest{Restart: true}); rep.Code != proto.CodeDenied {
		t.Fatalf("without a restart hook: %+v", rep)
	}
	var asked []string
	h.r.GuestRestart = func(v *VM) error { asked = append(asked, v.Name); return nil }
	if rep := askRestart(t, h, proto.ConnectRequest{Restart: true, Host: "example.com", Port: 443}); rep.Code != proto.CodeBadRequest {
		t.Fatalf("restart with a destination: %+v", rep)
	}
	if rep := askRestart(t, h, proto.ConnectRequest{Restart: true}); rep.Code != proto.CodeOK {
		t.Fatalf("restart: %+v", rep)
	}
	if rep := askRestart(t, h, proto.ConnectRequest{Restart: true}); rep.Code != proto.CodeDenied {
		t.Fatalf("second restart in one boot: %+v", rep)
	}
	if len(asked) != 1 || asked[0] != h.vm.Name {
		t.Fatalf("asked %v", asked)
	}
}
