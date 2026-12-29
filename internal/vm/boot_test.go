package vm

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"scuro/internal/kernelstore"
)

// emulated has what takes the place of KVM when a kernel starts on a computer
// of any architecture. A setting of Scuro cannot do this.
var emulated = map[string]struct{ options, cpu string }{
	"amd64": {"q35,accel=tcg,smm=off,vmport=off", "max"},
	"arm64": {"virt,accel=tcg,gic-version=2,dtb-randomness=on", "cortex-a76"}, // like a Raspberry Pi 5
}

// TestKernelStarts starts a finished guest kernel in an emulated VM, with the
// arguments that Scuro uses, a verified root disk and a virtual TPM. It needs no
// KVM. Name the kernel, for example
//
//	SCURO_BOOT_KERNEL=~/scuro-kernel/vmlinuz-cpu go test -run TestKernelStarts -v ./internal/vm
func TestKernelStarts(t *testing.T) {
	kernel := os.Getenv("SCURO_BOOT_KERNEL")
	if kernel == "" {
		t.Skip("SCURO_BOOT_KERNEL does not name a kernel")
	}
	info, err := kernelstore.Inspect(kernel)
	if err != nil {
		t.Fatal(err)
	}
	arch := info.Architecture
	tool := func(name string) string {
		path, err := exec.LookPath(name)
		if err != nil {
			if path, err = exec.LookPath("/usr/sbin/" + name); err != nil {
				t.Fatal(err)
			}
		}
		return path
	}
	run := func(env []string, name string, args ...string) string {
		cmd := exec.Command(name, args...)
		cmd.Env = append(os.Environ(), env...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
		return string(out)
	}

	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	for _, d := range []string{"dev", "proc", "sys", filepath.Dir(agentPath)} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	run([]string{"CGO_ENABLED=0", "GOOS=linux", "GOARCH=" + arch}, "go", "build", "-o", filepath.Join(root, agentPath), "./testdata/boot")
	disk := filepath.Join(dir, "root.raw")
	var mkfsArgs []string
	switch mode := os.Getenv("SCURO_BOOT_COMPRESS"); mode {
	case "":
		if os.Getpagesize() != 4096 {
			mkfsArgs = []string{"-b4096"}
		}
	case "lz4":
		mkfsArgs = []string{"-b4096", "-zlz4hc"}
	case "zstd":
		mkfsArgs = []string{"-b4096", "-zzstd"}
	default:
		t.Fatalf("unknown SCURO_BOOT_COMPRESS %q", mode)
	}
	run(nil, tool("mkfs.erofs"), append(mkfsArgs, disk, root)...)
	st, err := os.Stat(disk)
	if err != nil {
		t.Fatal(err)
	}
	blocks := (st.Size() + 4095) / 4096
	if err := os.Truncate(disk, blocks*4096); err != nil {
		t.Fatal(err)
	}
	verity := run(nil, tool("veritysetup"), "format", "--data-blocks="+strconv.FormatInt(blocks, 10), "--hash-offset="+strconv.FormatInt(blocks*4096, 10), disk, disk)
	field := func(name string) string {
		m := regexp.MustCompile(name + `:\s+(\S+)`).FindStringSubmatch(verity)
		if m == nil {
			t.Fatalf("no %q in\n%s", name, verity)
		}
		return m[1]
	}
	scratch := filepath.Join(dir, "scratch.raw")
	if err := os.WriteFile(scratch, make([]byte, 1<<20), 0o600); err != nil {
		t.Fatal(err)
	}

	c := &Config{
		Arch: arch, QEMU: tool(machines[arch].qemu), Name: "boot", CID: 3, VCPUs: 2, MemoryMiB: 512,
		Kernel: kernel, RootImage: disk, KernelSHA256: info.SHA256,
		Verity:  Verity{DataBlocks: uint64(blocks), RootHash: field("Root hash"), Salt: field("Salt")},
		Scratch: scratch, TPMSocket: filepath.Join(dir, "tpm.sock"), TPMRequired: true,
		QMPSocket: filepath.Join(dir, "qmp.sock"), ConsoleLog: filepath.Join(dir, "console.log"),
	}
	argv, err := c.Argv()
	if err != nil {
		t.Fatal(err)
	}
	set := func(option, value string) {
		argv[slices.Index(argv, option)+1] = value
	}
	set("-machine", emulated[arch].options)
	set("-cpu", emulated[arch].cpu)
	// The device for the connections to the host needs a module of the host.
	vsock := slices.IndexFunc(argv, func(a string) bool { return strings.HasPrefix(a, "vhost-vsock-pci,") })
	argv = slices.Delete(argv, vsock-1, vsock+1)

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	tpm := exec.CommandContext(ctx, tool("swtpm"), "socket", "--tpm2", "--tpmstate", "dir="+dir, "--ctrl", "type=unixio,path="+c.TPMSocket, "--terminate")
	if err := tpm.Start(); err != nil {
		t.Fatal(err)
	}
	defer tpm.Wait()
	defer cancel()
	for range 100 {
		if _, err := os.Stat(c.TPMSocket); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	const pause = 10 * time.Second
	go pauseVM(ctx, c, pause)
	out, err := exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput()
	console, _ := os.ReadFile(c.ConsoleLog)
	t.Logf("console:\n%s", console)
	if err != nil {
		t.Fatalf("QEMU: %v\n%s", err, out)
	}

	guest := map[string]string{}
	for _, line := range strings.Split(string(console), "\n") {
		if name, value, ok := strings.Cut(strings.TrimPrefix(strings.TrimSpace(line), "guest "), ": "); ok {
			guest[name] = value
		}
	}
	expect := func(name string, ok bool) {
		t.Helper()
		if !ok {
			t.Errorf("%s: %q", name, guest[name])
		}
	}
	expect("done", guest["done"] == "<nil>")
	expect("architecture", guest["architecture"] == arch)
	expect("kernel", guest["kernel"] == info.Version)
	expect("cpus", guest["cpus"] == "2")
	expect("options", guest["options"] == c.KernelCmdline())
	expect("root", strings.HasPrefix(guest["root"], "/dev/root / erofs ro"))
	expect("write to the root", strings.Contains(guest["write to the root"], "read-only file system"))
	expect("tpm", guest["tpm"] == "2")
	expect("random", guest["random"] == "<nil>")
	expect("disk vda", guest["disk vda"] == "scuro-root")
	expect("disk vdb", guest["disk vdb"] == "scuro-scratch")
	clock, _ := strconv.ParseInt(guest["clock"], 10, 64)
	expect("clock", time.Since(time.Unix(clock, 0)).Abs() < 5*time.Minute)
	before, _ := strconv.ParseInt(guest["clock before the pause"], 10, 64)
	after, _ := strconv.ParseInt(guest["clock after the pause"], 10, 64)
	expect("clock after the pause", time.Duration(after-before)*time.Second >= pause)
	expect("flaw meltdown", guest["flaw meltdown"] != "Vulnerable" && guest["flaw meltdown"] != "")
	if arch == "arm64" {
		expect("crypto", strings.Contains(guest["crypto"], "xts-aes-ce"))
	} else {
		expect("crypto", strings.Contains(guest["crypto"], "xts-aes-aesni"))
	}
}

// pauseVM stops the VM of c for a while when its first program asks for it.
func pauseVM(ctx context.Context, c *Config, pause time.Duration) {
	for ctx.Err() == nil {
		if console, _ := os.ReadFile(c.ConsoleLog); strings.Contains(string(console), "clock before the pause") {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	qmp, err := net.Dial("unix", c.QMPSocket)
	if err != nil {
		return
	}
	defer qmp.Close()
	fmt.Fprintln(qmp, `{"execute": "qmp_capabilities"} {"execute": "stop"}`)
	time.Sleep(pause)
	fmt.Fprintln(qmp, `{"execute": "cont"}`)
	time.Sleep(time.Second)
}
