package app

import (
	"bytes"
	"testing"
)

func TestStartForward(t *testing.T) {
	a := ForwardArgs{Name: "vm", Port: 8080, Listen: "127.0.0.1:9000", KeyFile: "/k"}
	for name, c := range map[string]struct {
		raw       bool
		tool, rc  int
		out, errs string
	}{
		"ready":     {out: "OK: Started a background forward from 127.0.0.1:9000 to vm:8080\n    Key file  /k\n"},
		"ready raw": {raw: true, out: "OK: Started a background forward from 127.0.0.1:9000 to vm:8080\n"},
		// systemd-run fails like this for a unit that ends before it is ready
		// and for a unit that is already loaded.
		"ended": {raw: true, tool: 4, rc: 1, errs: "Error: The forward to vm:8080 did not start\n    Hint: View the log: journalctl --user -u u.service -e\n"},
	} {
		t.Run(name, func(t *testing.T) {
			a.Raw = c.raw
			var out, errs bytes.Buffer
			rc := startForward("u.service", a, &out, &errs, func() int { return c.tool })
			if rc != c.rc || out.String() != c.out || errs.String() != c.errs {
				t.Errorf("exit %d\n%s%s", rc, &out, &errs)
			}
		})
	}
}
