package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"scuro/internal/app"
	"scuro/internal/policy"
)

// TestGPUPolicyMatchesExample checks that scuro gpu setup writes the same
// policy as images/debian/policy-gpu.json.
func TestGPUPolicyMatchesExample(t *testing.T) {
	debian, err := policy.Load("../../images/debian/policy.json")
	if err != nil {
		t.Fatal(err)
	}
	want, err := policy.Load("../../images/debian/policy-gpu.json")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := app.MarshalPolicy(gpuPolicy(debian))
	exp, _ := app.MarshalPolicy(want)
	if !bytes.Equal(got, exp) {
		t.Fatalf("gpu setup writes\n%s\nimages/debian/policy-gpu.json is\n%s", got, exp)
	}
}

// A debian-gpu policy kept from before setup wrote image.name boots no
// installed image, so setup says how to name it.
func TestKeptGPUPolicyNamesItsImage(t *testing.T) {
	dir := t.TempDir()
	base, err := os.ReadFile("../../images/debian/policy-gpu.json")
	if err != nil {
		t.Fatal(err)
	}
	named := filepath.Join(dir, "named.json")
	os.WriteFile(named, base, 0o644)
	unnamed := filepath.Join(dir, "unnamed.json")
	text, err := policy.SetImageName(base, "")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(unnamed, text, 0o644)
	if !namesImage(named) || namesImage(unnamed) {
		t.Fatalf("named %v, unnamed %v", namesImage(named), namesImage(unnamed))
	}
}

func TestValidDriverVersion(t *testing.T) {
	for v, ok := range map[string]bool{"595.112.07": true, "580": true, "": false, "5..1": false, ".1": false, "1.": false, "59a": false, "1;rm": false} {
		if validDriverVersion(v) != ok {
			t.Errorf("%q: want %v", v, ok)
		}
	}
}

func TestGPUVolumeKeyReusesExistingPair(t *testing.T) {
	path := filepath.Join(t.TempDir(), keyFile)
	if _, makeKey, err := gpuVolumeKey(path, true); err != nil || !makeKey {
		t.Fatalf("fresh package setup: %t %v", makeKey, err)
	}
	first, err := makeGPUVolumeKey(path)
	if err != nil {
		t.Fatal(err)
	}
	again, makeKey, err := gpuVolumeKey(path, true)
	if err != nil || makeKey || first.ID != again.ID {
		t.Fatalf("did not reuse key %q: %q %t %v", first.ID, again.ID, makeKey, err)
	}
}
