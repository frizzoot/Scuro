package cli

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"testing"

	"scuro/internal/buildinfo"
)

// TestVersionJSON: the build is as in the other programs, and the list of
// features is always there, because a missing list means v0.1.0-alpha.1.
func TestVersionJSON(t *testing.T) {
	var out, build bytes.Buffer
	if code := run([]string{"version", "-json"}, &out, &out); code != 0 {
		t.Fatalf("exit status %d: %s", code, out.String())
	}
	if err := buildinfo.VersionCommand(&build, "scuro", []string{"-json"}); err != nil {
		t.Fatal(err)
	}
	var got, want map[string]any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(build.Bytes(), &want); err != nil {
		t.Fatal(err)
	}
	if _, ok := got["capabilities"].([]any); !ok {
		t.Errorf("capabilities is %v, not a list", got["capabilities"])
	}
	for name, value := range want {
		if got[name] != value {
			t.Errorf("%s is %v, want %v", name, got[name], value)
		}
	}
	if len(got) != len(want)+1 {
		t.Errorf("fields %v, want those of the build and capabilities", got)
	}
}

func TestCapabilityNames(t *testing.T) {
	if !slices.IsSorted(capabilities) || len(slices.Compact(slices.Clone(capabilities))) != len(capabilities) {
		t.Errorf("sort the names and list each one once: %v", capabilities)
	}
	for _, c := range capabilities {
		if !regexp.MustCompile(`^[a-z]+(\.[a-z]+)*$`).MatchString(c) {
			t.Errorf("%q: use lowercase words with dots", c)
		}
	}
}
