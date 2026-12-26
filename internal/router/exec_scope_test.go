package router

import (
	"context"
	"fmt"
	"net"
	"testing"

	"scuro/internal/proto"
)

func TestExecRequiresLocalOptInMatchingInstanceAndReleasedTraffic(t *testing.T) {
	for _, why := range []string{"reused-name", "remote-route-only", "network-hold"} {
		t.Run(why, func(t *testing.T) {
			h := newHarness(t)
			v := execVM(t, "job", true)
			v.Instance = "new-instance"
			expected := v.Instance
			switch why {
			case "reused-name":
				expected = "old-instance"
			case "remote-route-only":
				v.Policy = mustPolicy(t, fmt.Sprintf(execPolicy, "job", `"remote":[{"peer":"lab","vm":"web","port":80}]`))
			case "network-hold":
				h.r.TrafficBlocked = func(int) bool { return true }
			}
			h.vms["job"] = v
			h.r.DialVM = func(context.Context, uint32) (net.Conn, error) {
				t.Fatal("refused request reached the guest")
				return nil, nil
			}
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			code := ""
			h.r.ServeHostExec(b, "job", expected, proto.ExecRequest{Argv: []string{"true"}}, func(c, _ string) error { code = c; return nil })
			if code != proto.CodeDenied {
				t.Fatalf("got %q", code)
			}
			if why == "reused-name" && h.r.ShutdownInstance("job", expected) == nil {
				t.Fatal("stale session could shut down the replacement")
			}
		})
	}
}
