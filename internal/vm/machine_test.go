package vm

import (
	"errors"
	"runtime"
	"slices"
	"strings"
	"testing"

	"scuro/internal/policy"
)

// TestARMDiffersOnlyInTheMachine starts from the x86-64 VMs that are compared
// with alpha 1. On ARM they must have the same disks, sandbox and settings.
func TestARMDiffersOnlyInTheMachine(t *testing.T) {
	tested := 0
	for name, c := range alpha1Configs() {
		if c.Disk != "" || len(c.GPUs) > 0 {
			c.Arch = "arm64"
			if _, err := c.Argv(); err == nil {
				t.Errorf("%s: started on ARM", name)
			}
			continue
		}
		want, err := c.Argv()
		if err != nil {
			t.Fatal(err)
		}
		c.Arch = "arm64"
		got, err := c.Argv()
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		for i, a := range want {
			switch {
			case strings.HasPrefix(a, "q35,"):
				want[i] = "virt,accel=kvm,gic-version=host,dtb-randomness=on"
			case strings.HasPrefix(a, "console=ttyS0 "):
				want[i] = strings.Replace(a, "ttyS0", "ttyAMA0", 1)
			case a == "tpm-tis,tpmdev=tpm0":
				want[i] = "tpm-tis-device,tpmdev=tpm0"
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", name, got, want)
		}
		tested++
	}
	if tested < 5 {
		t.Errorf("only %d VMs compared", tested)
	}
}

func TestEveryMachineNeedsKVM(t *testing.T) {
	for arch, m := range machines {
		if !strings.Contains(m.options, ",accel=kvm,") {
			t.Errorf("%s: %q does not ask for KVM", arch, m.options)
		}
	}
}

func TestSupported(t *testing.T) {
	config := func(arch string, change func(*Config)) *Config {
		c := &Config{Arch: arch, VCPUs: 8}
		change(c)
		return c
	}
	none := func(*Config) {}
	gpu := func(c *Config) { c.GPUs = []string{"0000:01:00.0"} }
	disk := func(c *Config) { c.Disk = "/disk" }
	cpus := func(c *Config) { c.VCPUs = 9 }
	for _, c := range []struct {
		name   string
		config *Config
		want   string // part of the error, or "" for none
	}{
		{"x86", config("amd64", none), ""},
		{"x86 GPU", config("amd64", gpu), ""},
		{"x86 disk", config("amd64", disk), ""},
		{"x86 9 CPUs", config("amd64", cpus), ""},
		{"ARM", config("arm64", none), ""},
		{"ARM GPU", config("arm64", gpu), "cannot have a GPU"},
		{"ARM disk", config("arm64", disk), "cannot start an imported disk"},
		{"ARM 9 CPUs", config("arm64", cpus), "at most 8 vCPUs, and the policy asks for 9"},
		{"other", config("riscv64", none), "this build is for riscv64"},
	} {
		err := c.config.supported()
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

func TestNoGPUAndNoDisk(t *testing.T) {
	here, x86, arm := machines[runtime.GOARCH], machines["amd64"], machines["arm64"]
	t.Cleanup(func() { machines[runtime.GOARCH] = here })
	machines[runtime.GOARCH] = x86
	if err := errors.Join(NoGPU(), NoDisk()); err != nil {
		t.Errorf("x86: %v", err)
	}
	machines[runtime.GOARCH] = arm
	if err := NoGPU(); err == nil || !strings.Contains(err.Error(), "cannot have a GPU") {
		t.Errorf("ARM GPU: %v", err)
	}
	if err := NoDisk(); err == nil || !strings.Contains(err.Error(), "cannot start an imported disk") {
		t.Errorf("ARM disk: %v", err)
	}
}

// The helper asks before it takes a GPU or prepares a disk.
func TestSupportedReadsThePolicy(t *testing.T) {
	p := &policy.Policy{Resources: policy.Resources{VCPUs: 9}, GPU: policy.GPU{Mode: policy.GPUVFIO, Card: "auto"}}
	here, x86 := machines[runtime.GOARCH], machines["amd64"]
	t.Cleanup(func() { machines[runtime.GOARCH] = here })
	machines[runtime.GOARCH] = machines["arm64"]
	err := Supported(p, true)
	if err == nil {
		t.Fatal("accepted")
	}
	for _, want := range []string{"GPU", "imported disk", "vCPUs"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q does not name %q", err, want)
		}
	}
	machines[runtime.GOARCH] = x86
	if err := Supported(p, true); err != nil {
		t.Error(err)
	}
}
