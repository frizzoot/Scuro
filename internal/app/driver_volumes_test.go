package app

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/imagesig"
	"scuro/internal/upgrade"
)

func TestReadDriverVolumesNeedsASignature(t *testing.T) {
	k, pub := newKey(t)
	bad, _ := newKey(t)
	keys, dir := t.TempDir(), t.TempDir()
	put(t, filepath.Join(keys, "me.pub"), pub)
	manifest := []byte(`{"version": 1, "driver": {"vendor": "nvidia", "version": "595.80", "revision": 1, "kernel_sha256": "x", "devices": ["0x2484"]}}`)
	for name, sig := range map[string][]byte{"good": imagesig.SignVolume(k, "good", manifest), "bad": imagesig.SignVolume(bad, "bad", manifest), "image": imagesig.Sign(k, "image", manifest)} {
		put(t, filepath.Join(dir, name, "manifest.json"), manifest)
		put(t, filepath.Join(dir, name, "manifest.sig"), sig)
	}
	data := []byte(`{"version": 1}`)
	put(t, filepath.Join(dir, "models", "manifest.json"), data)
	put(t, filepath.Join(dir, "models", "manifest.sig"), imagesig.SignVolume(k, "models", data))
	got := ReadDriverVolumes(dir, keys)
	if len(got) != 1 || got[0].Name != "good" || got[0].Version != "595.80" || got[0].Revision != 1 || len(got[0].Devices) != 1 {
		t.Fatalf("%+v", got)
	}
}

func TestDriverVolumesWithOlderFilesOfScuro(t *testing.T) {
	volume := func(name, version string, revision int) DriverVolume {
		return DriverVolume{Name: name, Vendor: "nvidia", Version: version, Revision: revision, KernelSHA256: "k"}
	}
	older := volume("older", DefaultNvidiaDriver, DriverRevision-1)
	current := volume("current", DefaultNvidiaDriver, DriverRevision)
	own := volume("own", "999.1", DriverRevision-1)
	for name, c := range map[string]struct {
		volumes   []DriverVolume
		version   string
		old       bool
		installed bool
	}{
		"none":                 {nil, "", false, false},
		"older":                {[]DriverVolume{older}, DefaultNvidiaDriver, true, false},
		"both":                 {[]DriverVolume{older, current}, DefaultNvidiaDriver, false, true},
		"both, other order":    {[]DriverVolume{current, older}, DefaultNvidiaDriver, false, true},
		"an own newer version": {[]DriverVolume{current, own}, "999.1", true, true},
	} {
		if got, want := driverFacts(c.volumes, "k"), (upgrade.DriverFacts{Version: c.version, Default: DefaultNvidiaDriver, OldFiles: c.old}); got != want {
			t.Errorf("%s: %+v", name, got)
		}
		if got := DriverInstalled(c.volumes, DefaultNvidiaDriver, "k"); got != c.installed {
			t.Errorf("%s: installed %v", name, got)
		}
	}
	if DriverInstalled([]DriverVolume{current}, DefaultNvidiaDriver, "another") || DriverInstalled([]DriverVolume{current}, "1.0", "k") {
		t.Error("the volume of another kernel or driver was accepted")
	}
	if both := []DriverVolume{older, current}; !newerDriver(both, "older") || newerDriver(both, "current") {
		t.Error("a machine on the older files must move, and only that one")
	}
}

// An installed driver volume is never replaced, so a changed wipe tool reaches
// a host only in a volume with another revision.
func TestDriverRevisionFollowsTheWipeTool(t *testing.T) {
	const wipeTool = "783491414168be83306ad681c3dfa44c4f6be8905152b38b23408de5982505b3"
	source, err := os.ReadFile("../../images/gpu/vram-wipe.c")
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(source); hex.EncodeToString(sum[:]) != wipeTool {
		t.Errorf("images/gpu/vram-wipe.c changed. If the program changed too, raise DriverRevision and REVISION in images/gpu/build-driver.sh. Then set the hash in this test to %x", sum)
	}
	script, err := os.ReadFile("../../images/gpu/build-driver.sh")
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("\nREVISION=%d\n", DriverRevision); !strings.Contains(string(script), want) {
		t.Errorf("images/gpu/build-driver.sh does not have %q", strings.TrimSpace(want))
	}
}
