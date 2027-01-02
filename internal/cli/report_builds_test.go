package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/buildinfo"
	"scuro/internal/helperipc"
)

func reportIdentity(revision, hash string) buildinfo.Identity {
	return buildinfo.Identity{Version: "v0.1.0-alpha.1", Revision: strings.Repeat(revision, 40), SourceState: "clean", GoVersion: "go1.24.7", GOOS: "linux", GOARCH: "amd64", SHA256: "sha256:" + strings.Repeat(hash, 64)}
}

func TestReportSchemaAndMixedBuilds(t *testing.T) {
	d := reportTestDeps()
	installed, running := reportIdentity("a", "a"), reportIdentity("b", "b")
	d.Installed = func(string) (buildinfo.Identity, error) { return installed, nil }
	base := d.Be
	d.Be = func(req helperipc.Request) (*helperipc.Response, error) {
		if req.Op == helperipc.OpBuildInfo {
			return &helperipc.Response{Builds: []buildinfo.Component{{Component: "daemon_router", Running: &running}, {Component: "helper", Running: &installed}}}, nil
		}
		return base(req)
	}
	var out, errb bytes.Buffer
	if rc := report([]string{"-json"}, d, &out, &errb); rc != 0 {
		t.Fatal(errb.String())
	}
	var doc reportDoc
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.SchemaVersion != reportSchema || len(doc.Builds) != 6 {
		t.Fatalf("report schema/builds: %s", out.String())
	}
	if doc.Builds[1].Status != "different" || doc.Builds[2].Status != "matching" {
		t.Fatalf("mixed installation not detected: %+v", doc.Builds)
	}
	if !strings.Contains(doc.Builds[1].Note, "when no VM is running") {
		t.Fatal("unsafe restart guidance")
	}
	if strings.Contains(out.String(), "path.key") {
		t.Fatal("private forward key leaked")
	}
	out.Reset()
	if rc := report([]string{"-json", "-summary"}, d, &out, &errb); rc != 0 {
		t.Fatal(errb.String())
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Builds) != 4 {
		t.Fatal("summary includes guest details")
	}
	for _, c := range doc.Builds {
		if c.VM != "" {
			t.Fatal("summary exposed guest names")
		}
	}
}

func TestGuestBuildIsReportedNotAttested(t *testing.T) {
	i := reportIdentity("b", "b")
	r := &app.ReportData{VMs: []helperipc.VMInfo{
		{Name: "live", State: helperipc.StateRunning, Stats: &helperipc.VMStats{AgentBuild: &i}},
		{Name: "stopped", State: helperipc.StateStopped},
		{Name: "paused", State: helperipc.StatePaused},
		{Name: "agentless", NoAgent: true},
	}}
	d := reportTestDeps()
	d.Installed = func(string) (buildinfo.Identity, error) { return reportIdentity("a", "a"), nil }
	app.ReadBuilds(r, d)
	if r.Builds[4].Status != "reported" || !strings.Contains(r.Builds[4].Note, "Attestation did not verify it") || !strings.Contains(r.Builds[4].Note, "Differs from") {
		t.Fatalf("guest guarantee overstated: %+v", r.Builds[4])
	}
	for i, want := range []string{"stopped", "paused", "not_applicable"} {
		if r.Builds[i+5].Status != want || r.Builds[i+5].Running != nil {
			t.Fatal("invented a running guest identity")
		}
	}
}
