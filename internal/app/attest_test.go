package app

import (
	"errors"
	"strings"
	"testing"

	"scuro/internal/agent"
	"scuro/internal/helperipc"
	"scuro/internal/kernelstore"
	"scuro/internal/olddata"
	"scuro/internal/tpm"
)

func TestMatchImage(t *testing.T) {
	root, kern := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	cmdline := `console=ttyS0 dm-mod.create="root,,,ro,0 20480 verity 1 /dev/vda /dev/vda 4096 4096 2560 2561 sha256 ` + root + ` 00ff" root=/dev/dm-0 scuro.tpm=on scuro.kernel_sha256=` + kern
	ev := []tpm.Event{{Name: agent.EventCmdline, Value: cmdline}, {Name: agent.EventStart, Value: "/bin/x"}}
	if p := MatchImage(ev, root, kern); len(p) != 0 {
		t.Errorf("genuine boot flagged: %v", p)
	}
	if p := MatchImage(ev, strings.Repeat("00", 32), kern); len(p) != 1 {
		t.Errorf("other root hash not caught: %v", p)
	}
	if p := MatchImage(ev, root, strings.Repeat("00", 32)); len(p) != 1 {
		t.Errorf("other kernel not caught: %v", p)
	}
	if p := CheckEventOrder(ev); p != nil {
		t.Errorf("order: %v", p)
	}
	if p := CheckEventOrder(append(ev, tpm.Event{Name: "late"})); len(p) != 1 {
		t.Error("an entry after workload-start must be reported")
	}
	if p := CheckEventOrder(ev[:1]); len(p) != 1 {
		t.Error("a log without workload-start must be reported")
	}
}

func TestImageProblemsFailClosed(t *testing.T) {
	a := &helperipc.Attestation{Image: "base", Manifest: "sha256:aa"}
	ok := func(*helperipc.Attestation) (string, string, error) { return "aa", "bb", nil }
	if p := ImageProblems(&helperipc.Attestation{Image: "base"}, ok); len(p) == 0 {
		t.Error("unknown build: comparison skipped without a problem")
	}
	bad := func(*helperipc.Attestation) (string, string, error) {
		return "", "", errors.New("signature does not verify")
	}
	if p := ImageProblems(a, bad); len(p) == 0 {
		t.Error("unverifiable image: comparison skipped without a problem")
	}
	// A comparison that can be made but finds nothing measured is a problem too.
	if p := ImageProblems(a, ok); len(p) == 0 {
		t.Error("empty measurements matched an image")
	}
}

// The boot is compared with the build and the kernel that the VM started, not
// with what is installed or selected now.
func TestSignedBoot(t *testing.T) {
	const (
		imageKernel = "8254c329a92850f6d539dd376f4816ee2764517da5e0235514af433164480d7a"
		replaced    = "sha256:0ebbe755a1ab6448b12f79ad917ed9de0c8263acf312dd60679f8483b082d402"
		installed   = "sha256:732bb45f3c9c45c03497eae4eb0e232f4fd364b36caf0f5923a01b1c61a90ecd"
	)
	images, keys := olddata.Alpha1.Dir(t, "helper/images"), olddata.Alpha1.Dir(t, "etc/image-keys")
	kernels := &kernelstore.Store{Dir: olddata.Alpha1.Dir(t, "helper/kernels"), KeysDir: olddata.Alpha1.Dir(t, "etc/kernel-keys")}
	selected, err := kernels.Current("gpu")
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		a      helperipc.Attestation
		kernel string
		wrong  string
	}{
		"the installed build":        {helperipc.Attestation{Image: "base", Manifest: installed, KernelSHA256: imageKernel}, imageKernel, ""},
		"a build that was replaced":  {helperipc.Attestation{Image: "base", Manifest: replaced, KernelSHA256: imageKernel}, imageKernel, ""},
		"a kernel of the host":       {helperipc.Attestation{Image: "base", Manifest: installed, KernelSHA256: selected.KernelSHA256, KernelKind: "gpu"}, selected.KernelSHA256, ""},
		"a kernel of the other kind": {helperipc.Attestation{Image: "base", Manifest: installed, KernelSHA256: selected.KernelSHA256, KernelKind: "cpu"}, "", "is not stored"},
		"an unsigned kernel":         {helperipc.Attestation{Image: "base", Manifest: installed, KernelSHA256: imageKernel, KernelKind: "gpu"}, "", "is not stored"},
		// The helper started another kernel than the policy says.
		"a kernel that is not the image's": {helperipc.Attestation{Image: "base", Manifest: installed, KernelSHA256: selected.KernelSHA256}, imageKernel, ""},
		"a build that is gone":             {helperipc.Attestation{Image: "base", Manifest: "sha256:" + imageKernel}, "", "not on this host"},
		"another name":                     {helperipc.Attestation{Image: "imported", Manifest: replaced}, "", "signature"},
	} {
		root, kernel, err := signedBoot(&c.a, images, keys, kernels)
		if c.wrong != "" {
			if err == nil || !strings.Contains(err.Error(), c.wrong) {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err != nil || root != imageKernel || kernel != c.kernel {
			t.Errorf("%s: root %s, kernel %s, %v", name, root, kernel, err)
		}
	}

	// Without the publisher's key, no build is signed.
	if _, _, err := signedBoot(&helperipc.Attestation{Image: "base", Manifest: installed}, images, t.TempDir(), kernels); err == nil {
		t.Error("a build without a trusted signature was accepted")
	}
}
