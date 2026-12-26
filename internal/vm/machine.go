package vm

import (
	"errors"
	"fmt"
	"runtime"

	"scuro/internal/policy"
)

// machine is what differs between the architectures of a VM. KVM cannot run a
// guest of another architecture, so the guest always has that of the host.
type machine struct {
	qemu    string // name of the QEMU program
	minQEMU [2]int // oldest version that knows the options below
	options string // value of -machine. Always KVM: no setting turns it off
	console string // what the guest kernel calls the serial port
	tpm     string // QEMU device of the virtual TPM
	// maxVCPUs is the limit of the interrupt controller, or 0 if the policy
	// has the lower limit.
	maxVCPUs int
	// passthrough and disks say if a VM can have GPUs, and if it can start
	// from an imported disk.
	passthrough, disks bool
}

var machines = map[string]machine{
	// An encrypted vault is sealed to the kernel command line, which has the
	// console: see TestX86BootMatchesAlpha1 before you change this row.
	"amd64": {
		qemu: "qemu-system-x86_64",
		// The -sandbox options.
		minQEMU: [2]int{5, 0},
		options: "q35,accel=kvm,smm=off,vmport=off",
		console: "ttyS0",
		// tpm-tis works with SeaBIOS and Linux alike.
		tpm:         "tpm-tis",
		passthrough: true,
		disks:       true,
	},
	"arm64": {
		qemu: "qemu-system-aarch64",
		// dtb-randomness. Older versions stop at an unknown option.
		minQEMU: [2]int{7, 1},
		// gic-version=host: the interrupt controller has the version of the
		// host's, which is the only one that every host supports.
		// dtb-randomness: QEMU gives the guest kernel its first random seed.
		// It is the default, but the guest makes keys early, so say it.
		options: "virt,accel=kvm,gic-version=host,dtb-randomness=on",
		console: "ttyAMA0",
		tpm:     "tpm-tis-device",
		// Version 2 of the interrupt controller, for example in a Raspberry
		// Pi 5, has 8 CPUs. Version 3 has more, but has not been tested.
		maxVCPUs: 8,
	},
}

func (c *Config) arch() string {
	if c.Arch != "" {
		return c.Arch
	}
	return runtime.GOARCH
}

func (c *Config) machine() machine { return machines[c.arch()] }

// HostSupported says why Scuro cannot run VMs on this architecture, or nil.
func HostSupported() error {
	return new(Config).knownMachine()
}

func (c *Config) knownMachine() error {
	if _, ok := machines[c.arch()]; !ok {
		return fmt.Errorf("this build is for %s, and Scuro runs VMs only on amd64 and arm64", c.arch())
	}
	return nil
}

// QEMU returns the name of the QEMU program that runs VMs on a host of this
// architecture, and the oldest version that can. ok is false where Scuro runs
// no VMs.
func QEMU(arch string) (program string, oldest [2]int, ok bool) {
	m, ok := machines[arch]
	return m.qemu, m.minQEMU, ok
}

// Supported says why this architecture cannot run a VM with policy p, or nil.
// disk: the VM starts from an imported disk.
func Supported(p *policy.Policy, disk bool) error {
	var c Config
	c.FromPolicy(p)
	if p.GPU.Mode == policy.GPUVFIO && len(c.GPUs) == 0 {
		c.GPUs = []string{p.GPU.Card} // not looked up yet
	}
	if disk {
		c.Disk = "/"
	}
	return c.supported()
}

// NoGPU says why VMs on this host cannot have a GPU, or nil.
func NoGPU() error { return (&Config{GPUs: []string{"any"}}).supported() }

// NoDisk says why VMs on this host cannot start from an imported disk, or nil.
func NoDisk() error { return (&Config{Disk: "any"}).supported() }

func (c *Config) supported() error {
	if err := c.knownMachine(); err != nil {
		return err
	}
	m := c.machine()
	var errs []error
	if len(c.GPUs) > 0 && !m.passthrough {
		errs = append(errs, errors.New("a VM on an ARM computer cannot have a GPU"))
	}
	if c.Disk != "" && !m.disks {
		errs = append(errs, errors.New("an ARM computer cannot start an imported disk"))
	}
	if m.maxVCPUs > 0 && c.VCPUs > m.maxVCPUs {
		errs = append(errs, fmt.Errorf("a VM on an ARM computer can have at most %d vCPUs, and the policy asks for %d", m.maxVCPUs, c.VCPUs))
	}
	return errors.Join(errs...)
}
