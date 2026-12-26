package cli

import (
	"errors"
	"os"
	"syscall"

	"scuro/internal/daemon"
	"scuro/internal/tpm"
)

// HostTPMDevice is the kernel's TPM resource manager on the host.
const hostTPMDevice = "/dev/tpmrm0"

// openHostTPM opens the host's TPM for sealing the secret store. The caller
// closes it as soon as the store key is open: the daemon does not keep the
// device. A host without a TPM returns daemon.ErrNoSealer.
func openHostTPM() (daemon.Sealer, func(), error) {
	// Blocking, not os.OpenFile: see agent.OpenTPM (the device supports poll,
	// and non-blocking mode makes a read straight after a write find nothing).
	fd, err := syscall.Open(hostTPMDevice, syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	if errors.Is(err, syscall.ENOENT) {
		return nil, func() {}, daemon.ErrNoSealer
	}
	if err != nil {
		return nil, func() {}, err
	}
	f := os.NewFile(uintptr(fd), hostTPMDevice)
	return tpm.New(f), func() { f.Close() }, nil
}
