package daemon

import (
	"strings"
	"testing"

	"scuro/internal/helperipc"
)

// goneHelper has the logs of a VM of uid 1000 that was forgotten when it stopped.
type goneHelper struct{ *lifeHelper }

func (h goneHelper) Do(req helperipc.Request) (*helperipc.Response, error) {
	if req.Op != helperipc.OpLogs {
		return h.lifeHelper.Do(req)
	}
	if req.RecordedOwner && req.Owner == 1000 && req.Name == "demo" {
		return &helperipc.Response{Log: "why it stopped\n"}, nil
	}
	return &helperipc.Response{Error: "helper: no console log"}, nil
}

func TestLogsOfAForgottenVM(t *testing.T) {
	d, h := newLife(t)
	d.Helper = goneHelper{h}
	logs := helperipc.Request{Op: helperipc.OpLogs, Name: "demo"}
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base", Forget: true}))
	if r := d.DoAs(2000, logs); !strings.Contains(r.Error, "only its owner or root") {
		t.Errorf("logs of a running VM of another user: %q", r.Error)
	}
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}))
	if r := must(t, d.DoAs(1000, logs)); r.Log != "why it stopped\n" {
		t.Errorf("its owner got %q", r.Log)
	}
	for _, uid := range []int{1000, 2000} {
		req := logs
		if uid == 1000 {
			req.Name = "never"
		}
		if r := d.DoAs(uid, req); r.Log != "" || !strings.Contains(r.Error, "is not running and has no saved definition here") {
			t.Errorf("uid %d, %s: %+v", uid, req.Name, r)
		}
	}
	logs.RecordedOwner = true
	refused(t, "a field of the daemon", d.DoAs(1000, logs))
}
