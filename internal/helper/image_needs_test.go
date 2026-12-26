package helper

import (
	"strings"
	"testing"

	"scuro/internal/imagesig"
	"scuro/internal/policy"
)

func TestImageNeedsAreReadAndChecked(t *testing.T) {
	dir := t.TempDir()
	writeImage(t, dir, strings.Replace(goodManifest, `"version":2,`, `"version":2,"needs":{"vault":true,"scratch":true},`, 1))
	img, err := LoadImage(dir, "base", false, []imagesig.PublicKey{testKey.pub})
	if err != nil {
		t.Fatal(err)
	}
	if !img.Needs.Vault || !img.Needs.Scratch {
		t.Fatalf("needs not read: %+v", img.Needs)
	}
	p := &policy.Policy{Name: "box"}
	if err := CheckNeeds("base", img.Needs, p); err == nil || !strings.Contains(err.Error(), "vault_mib") {
		t.Errorf("no vault: %v", err)
	}
	p.Resources.VaultMiB = 1024
	if err := CheckNeeds("base", img.Needs, p); err == nil || !strings.Contains(err.Error(), "scratch_mib") {
		t.Errorf("no scratch: %v", err)
	}
	p.Resources.ScratchMiB = 128
	if err := CheckNeeds("base", img.Needs, p); err != nil {
		t.Error(err)
	}
	if err := CheckNeeds("base", ImageNeeds{}, &policy.Policy{}); err != nil {
		t.Errorf("an image without needs refused: %v", err)
	}
}
