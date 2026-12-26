package agent

import (
	"errors"
	"os"
	"syscall"

	"scuro/internal/tpm"
)

// OpenTPM opens the kernel's TPM resource manager and makes the attestation
// key. The device is root-only, so the workload, which runs as another user,
// cannot use the TPM.
func OpenTPM() (*Measurer, error) {
	// Opened with syscall.Open, not os.OpenFile: the TPM device supports
	// poll, so os.OpenFile would put it in non-blocking mode, where the
	// kernel runs each command in the background and a read straight after
	// the write finds no answer yet (Go reports that as EOF). Blocking, the
	// write runs the command and the read returns its response.
	fd, err := syscall.Open("/dev/tpmrm0", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if errors.Is(err, syscall.ENOENT) {
		return nil, errNoTPM
	}
	if err != nil {
		return nil, err
	}
	return NewMeasurer(tpm.New(os.NewFile(uintptr(fd), "/dev/tpmrm0")))
}
