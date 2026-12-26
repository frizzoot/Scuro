package helperipc

import (
	"errors"
	"net"
	"os"
	"syscall"
)

// Default root-owned directories. The helper's flags, the CLI and the image
// builder all start from these, so they are named once here.
const (
	PeerSetupMarker      = "/run/scuro-peer-setup"
	OpBuildInfo          = "build-info"
	OpUpgradeCheck       = "upgrade-check"
	DefaultImagesDir     = "/var/lib/scuro/images"
	DefaultVolumesDir    = "/var/lib/scuro/volumes"
	DefaultImageKeysDir  = "/etc/scuro/image-keys"
	DefaultMinReleaseDir = "/var/lib/scuro/min-release"
	DefaultVaultDir      = "/var/lib/scuro/vaults"
)

// PeerUID returns the uid of the process on the other end of a unix socket,
// as the kernel recorded it when the connection was made.
func PeerUID(c *net.UnixConn) (int, error) {
	rc, err := c.SyscallConn()
	if err != nil {
		return -1, err
	}
	var cred *syscall.Ucred
	var cerr error
	if err := rc.Control(func(fd uintptr) {
		cred, cerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return -1, err
	}
	if cerr != nil {
		return -1, cerr
	}
	return int(cred.Uid), nil
}

// HostProgram returns the installed path of a Scuro program. A package puts
// it in /usr/bin and the source installer in /usr/local/bin; the first that
// exists wins, and the source location is the default.
func HostProgram(name string) string {
	for _, dir := range []string{"/usr/bin", "/usr/local/bin"} {
		if fi, err := os.Stat(dir + "/" + name); err == nil && fi.Mode().IsRegular() {
			return dir + "/" + name
		}
	}
	return "/usr/local/bin/" + name
}

// UpgradeInProgress reports whether a host installer has stopped admission.
// The markers live directly under root-owned /run and span service restarts.
func UpgradeInProgress() bool {
	for _, path := range []string{PeerSetupMarker, "/run/scuro-upgrade-source", "/run/scuro-upgrade-package"} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}
