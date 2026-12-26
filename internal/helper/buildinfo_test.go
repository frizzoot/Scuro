package helper

import (
	"scuro/internal/helperipc"
	"testing"
)

func TestBuildInfoHasNoCallerSelectedFiles(t *testing.T) {
	s := testServer(t)
	r := s.Do(helperipc.Request{Op: helperipc.OpBuildInfo})
	if r.Error != "" || r.Build == nil || r.Build.Validate() != nil {
		t.Fatalf("build info: %+v", r)
	}
	for _, req := range []helperipc.Request{{Op: helperipc.OpBuildInfo, Name: "/etc/shadow"}, {Op: helperipc.OpBuildInfo, Image: "base"}, {Op: helperipc.OpBuildInfo, All: true}, {Op: helperipc.OpBuildInfo, Devices: []string{"anything"}}} {
		if s.Do(req).Error == "" {
			t.Fatal("accepted caller-selected diagnostic data")
		}
	}
}
