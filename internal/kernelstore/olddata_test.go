package kernelstore

import (
	"path/filepath"
	"testing"

	"scuro/internal/olddata"
	"scuro/internal/strictjson"
)

func TestReadOldKernels(t *testing.T) {
	olddata.Each(t, func(t *testing.T, old olddata.Release) {
		s := &Store{Dir: filepath.Join(old.Dir(t, "helper/kernels")), KeysDir: old.Dir(t, "etc/kernel-keys")}
		for _, kind := range []string{"cpu", "gpu"} {
			k, err := s.Current(kind)
			if err != nil {
				t.Fatal(err)
			}
			if k.Release != 2 || k.Version != "6.18.63-scuro-"+kind || k.Kind != kind || (k.ModuleCertSHA256 != "") != (kind == "gpu") {
				t.Errorf("the %s kernel is %+v", kind, k)
			}
			if kept, err := s.Retained(kind, k.KernelSHA256); err != nil || kept.Digest != k.Digest {
				t.Errorf("the kept %s kernel: %+v, %v", kind, kept, err)
			}
			if next, err := s.NextRelease(kind); err != nil || next != 3 {
				t.Errorf("the next %s release is %d (%v)", kind, next, err)
			}
		}
	})
}

func TestReadOldARMKernel(t *testing.T) {
	s := &Store{Dir: olddata.Alpha4.Dir(t, "arm64/helper/kernels"), KeysDir: olddata.Alpha4.Dir(t, "arm64/etc/kernel-keys"), arch: arm64}
	k, err := s.Current("cpu")
	if err != nil {
		t.Fatal(err)
	}
	if k.Release != 1 || k.Version != "6.18.71-scuro-cpu" || k.Architecture != arm64 {
		t.Errorf("the kernel is %+v", k)
	}
	if err := s.CheckHost(k); err != nil {
		t.Error(err)
	}
}

func TestKernelOfNewerVersion(t *testing.T) {
	for change, drop := range map[string][]string{`"future_field":true`: nil, `"schema_version":2`: {"schema_version"}, `"schema_version":2,"release":"a"`: {"schema_version", "release"}} {
		dir := olddata.Alpha4.Dir(t, "helper/kernels")
		unchanged := olddata.Later(t, filepath.Join(dir, "cpu/current.json"), change, drop...)
		s := &Store{Dir: dir, KeysDir: olddata.Alpha4.Dir(t, "etc/kernel-keys")}
		if _, err := s.Current("cpu"); !strictjson.IsNewer(err) {
			t.Errorf("%s: %v", change, err)
		}
		if _, err := s.Current("gpu"); err != nil {
			t.Errorf("the other kernel: %v", err)
		}
		unchanged()
	}
}
