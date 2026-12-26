package policy

import (
	"strings"
	"testing"
)

func TestHostnameStem(t *testing.T) {
	for label, want := range map[string]string{
		"web":                          "web",
		"Production Web Server":        "production-web-server",
		"John's Sandbox":               "johns-sandbox",
		"John’s Sandbox":               "johns-sandbox",
		"GPU Worker #2":                "gpu-worker-2",
		"Ubuntu 26.04":                 "ubuntu-26-04",
		"3D Renderer":                  "vm-3d-renderer",
		"Host":                         "vm-host",
		"東京":                           "vm",
		"--a--b--":                     "a-b",
		strings.Repeat("a", 80):        strings.Repeat("a", 63),
		strings.Repeat("a", 62) + " b": strings.Repeat("a", 62),
	} {
		got := HostnameStem(label)
		if got != want {
			t.Errorf("%q: got %q, want %q", label, got, want)
		}
		if !ValidName(got) {
			t.Errorf("%q: %q is not a valid name", label, got)
		}
	}
}

func TestHostnameCandidateKeepsTheSuffix(t *testing.T) {
	if got := HostnameCandidate("Database", 2); got != "database-2" {
		t.Errorf("got %q", got)
	}
	long := strings.Repeat("a", 61) + "-b"
	got := HostnameCandidate(long, 12)
	if len(got) > 63 || !strings.HasSuffix(got, "-12") || !ValidName(got) || strings.Contains(got, "--") {
		t.Errorf("long: %q", got)
	}
	// The same label gives the same suggestions.
	if HostnameCandidate("GPU Worker #2", 3) != HostnameCandidate("GPU Worker #2", 3) {
		t.Error("not deterministic")
	}
}

func TestCheckLabel(t *testing.T) {
	for _, ok := range []string{"web", "Production Web Server", "東京", "GPU Worker #2", strings.Repeat("é", MaxLabelRunes)} {
		if err := CheckLabel(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", " web", "web ", "a\nb", "a\tb", "a b", "a‮b", "a⁦b", "a\x1b[31mb", "\xff", strings.Repeat("a", MaxLabelRunes+1)} {
		if err := CheckLabel(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
