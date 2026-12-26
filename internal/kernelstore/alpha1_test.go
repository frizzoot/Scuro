package kernelstore

import (
	"path/filepath"
	"testing"

	"scuro/internal/alpha1test"
)

func TestReadAlpha1Kernels(t *testing.T) {
	s := &Store{Dir: filepath.Join(alpha1test.Dir(t, "helper/kernels")), KeysDir: alpha1test.Dir(t, "etc/kernel-keys")}
	for _, kind := range []string{"cpu", "gpu"} {
		k, err := s.Current(kind)
		if err != nil {
			t.Fatal(err)
		}
		if k.Release != 2 || k.Version != "6.18.63-scuro-"+kind || k.Kind != kind || (k.ModuleCertSHA256 != "") != (kind == "gpu") {
			t.Errorf("the %s kernel is %+v", kind, k)
		}
		if old, err := s.Retained(kind, k.KernelSHA256); err != nil || old.Digest != k.Digest {
			t.Errorf("the kept %s kernel: %+v, %v", kind, old, err)
		}
		if next, err := s.NextRelease(kind); err != nil || next != 3 {
			t.Errorf("the next %s release is %d (%v)", kind, next, err)
		}
	}
}
