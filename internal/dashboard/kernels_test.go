package dashboard

import (
	"os"
	"strings"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/term"
)

// TestKernelFactsSeeKeyChanges: the kernel cache key changes when a trusted
// key is added or removed, so a revocation is never hidden by the cache.
func TestKernelFactsSeeKeyChanges(t *testing.T) {
	store, keys, images := t.TempDir(), t.TempDir(), t.TempDir()
	before := app.KernelFacts(store, keys, images, "")
	if again := app.KernelFacts(store, keys, images, ""); again != before {
		t.Fatal("facts changed without a file change")
	}
	if err := os.WriteFile(keys+"/k.pub", []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	added := app.KernelFacts(store, keys, images, "")
	if added == before {
		t.Fatal("adding a key did not change the facts")
	}
	if err := os.Remove(keys + "/k.pub"); err != nil {
		t.Fatal(err)
	}
	if app.KernelFacts(store, keys, images, "") == added {
		t.Fatal("removing a key did not change the facts")
	}
	if err := os.MkdirAll(images+"/web", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(images+"/web/vmlinuz", []byte("k"), 0o644); err != nil {
		t.Fatal(err)
	}
	if app.KernelFacts(store, keys, images, "") == added {
		t.Fatal("a new image kernel did not change the facts")
	}
}

func TestKernelRecoveryHintTakesPriorityOverOlderImages(t *testing.T) {
	m := storageModel()
	m.stSec = stKernels
	m.stor.Kernels = []app.KernelInfo{{Kind: "cpu", Error: "bad signature"}}
	m.stor.ImageKernels = []app.ImageKernel{{State: "older"}}
	out := plainScreen(m)
	if !strings.Contains(out, "Install a signed kernel release again") {
		t.Fatalf("selected kernel's recovery hint missing:\n%s", out)
	}
}

func TestDashboardKernelsSection(t *testing.T) {
	m := storageModel()
	sha := strings.Repeat("ab", 32)
	m.stor.Kernels = []app.KernelInfo{{Kind: "cpu", Path: "/k/vmlinuz-cpu", Version: "6.18.60", SHA256: sha, Built: time.Now().Unix()}, {Kind: "gpu", Path: "/k/vmlinuz-gpu", Error: "not found"}}
	m.stor.ImageKernels = []app.ImageKernel{{Image: "base", Version: "6.18.60", SHA256: sha, State: "current", Kind: "cpu"}, {Image: "spare", Version: "6.18.41", State: "older"}}
	m.stSec, m.stLoaded = stKernels, true
	out := strings.Join(m.kernelTable(m.stor, 120, 20), "\n")
	for _, want := range []string{"CPU", "6.18.60", "Not Installed (Optional)", "1 image was built with an older kernel"} {
		if !strings.Contains(out, want) {
			t.Errorf("kernels section lacks %q:\n%s", want, out)
		}
	}
	if cell, style := imageKernelCell(m.stor.ImageKernels, "spare"); cell != "6.18.41 (Older)" || style != term.AnsiYellow {
		t.Errorf("image cell %q %q", cell, style)
	}
	if a := press(m, "d"); a != nil || m.mode == modeConfirm {
		t.Error("d on the Kernels section asked to remove something")
	}
}
