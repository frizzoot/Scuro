// The first program of the guest in TestKernelStarts. It takes the place of the
// Scuro agent, prints what the kernel gives it and turns the VM off.
package main

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"scuro/internal/agent"
)

func say(name string, value any) { fmt.Printf("guest %s: %v\n", name, value) }

func file(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return err.Error()
	}
	return strings.TrimSpace(string(data))
}

func main() {
	defer func() {
		say("done", recover())
		syscall.Sync()
		syscall.Reboot(syscall.LINUX_REBOOT_CMD_POWER_OFF)
	}()
	start := time.Now()
	say("clock", start.Unix())
	for dir, kind := range map[string]string{"/proc": "proc", "/sys": "sysfs", "/dev": "devtmpfs"} {
		if err := syscall.Mount(kind, dir, kind, 0, ""); err != nil && err != syscall.EBUSY {
			say("mount "+dir, err)
		}
	}
	say("architecture", runtime.GOARCH)
	say("kernel", file("/proc/sys/kernel/osrelease"))
	say("cpus", runtime.NumCPU())
	say("options", file("/proc/cmdline"))
	say("root", strings.SplitN(file("/proc/mounts"), "\n", 2)[0])
	say("write to the root", os.WriteFile("/file", nil, 0o600))
	say("tpm", file("/sys/class/tpm/tpm0/tpm_version_major"))
	key := make([]byte, 32)
	_, err := rand.Read(key)
	say("random", err)
	say("random after", time.Since(start).Round(time.Millisecond))
	var drivers []string
	for _, line := range strings.Split(file("/proc/crypto"), "\n") {
		if name, ok := strings.CutPrefix(line, "driver       : "); ok {
			drivers = append(drivers, name)
		}
	}
	say("crypto", strings.Join(drivers, " "))
	flaws, _ := filepath.Glob("/sys/devices/system/cpu/vulnerabilities/*")
	for _, f := range flaws {
		say("flaw "+filepath.Base(f), file(f))
	}
	// The test stops the VM here for a few seconds, as a host that sleeps does.
	go agent.KeepClock(500 * time.Millisecond)
	say("clock before the pause", time.Now().Unix())
	time.Sleep(6 * time.Second)
	say("clock after the pause", time.Now().Unix())
	disks, _ := filepath.Glob("/sys/block/vd*/serial")
	for _, d := range disks {
		say("disk "+filepath.Base(filepath.Dir(d)), file(d))
	}
}
