package dashboard

import (
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/helperipc"
)

// Only a project write was attempted. The retry must not claim a policy change.
func TestPRRecordOnlyRetryMessage(t *testing.T) {
	m := netModel()
	m.w, m.h = 120, 40
	a := app.DashAction{Req: helperipc.Request{Op: opRouteApply, Name: "web"}, Local: true, Argv: []string{"web", "api", "8080", "remove", "digest", "/p/demo/scuro.json", "", "/p/demo/scuro.json"}}
	m.result(dashResult{act: a, resp: &helperipc.Response{}, steps: []recStep{{name: "Update project demo", result: "Failed", why: "the file is locked"}}})
	if !strings.Contains(m.status, "project") || strings.Contains(m.status, "The VM rules changed") {
		t.Fatalf("failed project-only retry: %q", m.status)
	}
}
