package agent

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"
)

var wipeSetting VRAMWipe

// SetVRAMWipe records what the host asked for. Call it once, early.
func SetVRAMWipe(w VRAMWipe) { wipeSetting = w }

// WipeBeforeWorkload zeroes GPU memory if the host said the card may hold an
// earlier VM's data. A failure is an error: the workload must not start.
func WipeBeforeWorkload() error {
	if !wipeSetting.First {
		return nil
	}
	if err := RunVRAMWipe("first"); err != nil {
		return fmt.Errorf("cannot clear GPU memory left by an earlier VM: %w", err)
	}
	return nil
}

// WipeAfterWorkload ends every other process, so nothing still holds GPU
// memory, then zeroes it. It never returns an error: the VM is shutting down
// either way, and the host only clears its mark when it sees the success line.
func WipeAfterWorkload() {
	if !wipeSetting.Exit {
		return
	}
	if _, err := os.Stat("/dev/nvidiactl"); err != nil {
		return // the GPU driver never came up; the workload had no GPU access
	}
	syscall.Kill(-1, syscall.SIGKILL)
	time.Sleep(300 * time.Millisecond)
	// An error is not returned: the next VM wipes the card again before it starts.
	_ = RunVRAMWipe("exit")
}

// RunVRAMWipe runs the wipe tool, retrying while the driver is still
// releasing the previous context's memory (exit 2). Output goes to the
// console. which names the stage in the log: "first" or "exit".
func RunVRAMWipe(which string) error {
	tool, env := VRAMWipePath, []string{"PATH=/usr/bin:/bin", "CUDA_CACHE_DISABLE=1"}
	if _, err := os.Stat(DriverWipePath); err == nil {
		// The GPU driver volume's own tool, with the driver's libraries.
		tool, env = DriverWipePath, append(env, "LD_LIBRARY_PATH="+driverLib)
	} else if _, err := os.Stat(VRAMWipePath); err != nil {
		return fmt.Errorf("this image has no %s", VRAMWipePath)
	}
	var last error
	for try := 0; try < 4; try++ {
		if try > 0 {
			time.Sleep(time.Second)
		}
		cmd := exec.Command(tool)
		cmd.Env = env
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		last = runChildFor(cmd, 60*time.Second)
		if last == nil {
			// The host looks for exactly this line (internal/helper/vramwipe.go).
			Logf("vram wipe (%s): ok", which)
			return nil
		}
	}
	Logf("vram wipe (%s): FAILED: %v", which, last)
	return last
}
