package helperipc

import (
	"errors"
	"net"
	"os"
	"slices"
	"strings"
	"syscall"
)

// Default root-owned directories. The helper's flags, the CLI and the image
// builder all start from these, so they are named once here.
const (
	PeerSetupMarker      = "/run/scuro-peer-setup"
	SourceMarker         = "/run/scuro-upgrade-source"         // packaging/install.sh
	PackageMarker        = "/run/scuro-upgrade-package"        // packaging/nfpm/scripts/preinstall.sh
	UnfinishedMarker     = "/var/lib/scuro/install-unfinished" // both installers; a restart keeps it
	OpBuildInfo          = "build-info"
	OpUpgradeCheck       = "upgrade-check"
	DefaultImagesDir     = "/var/lib/scuro/images"
	DefaultVolumesDir    = "/var/lib/scuro/volumes"
	DefaultImageKeysDir  = "/etc/scuro/image-keys"
	DefaultMinReleaseDir = "/var/lib/scuro/min-release"
	DefaultVaultDir      = "/var/lib/scuro/vaults"
)

// Controllers are the cgroup controllers that limit a VM.
var Controllers = []string{"memory", "cpu", "pids"}

// MissingControllers returns the Controllers that are not in the text of a
// cgroup.controllers file.
func MissingControllers(file string) []string {
	var missing []string
	have := strings.Fields(file)
	for _, c := range Controllers {
		if !slices.Contains(have, c) {
			missing = append(missing, c)
		}
	}
	return missing
}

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

// InstallRunning returns why no VM may start while an installer replaces
// Scuro's programs, or nil. The markers live directly under root-owned /run and
// span service restarts. An installer that was cut off leaves its marker,
// because nobody knows then which files it replaced. So say how to go on.
// A restart clears /run, so UnfinishedMarker says the same on the disk.
func InstallRunning() error { return installRunning(marked) }

// HostChange is InstallRunning, and also covers a change of the peering setting.
func HostChange() error { return hostChange(marked) }

// UpgradeInProgress reports whether a host change has stopped admission.
func UpgradeInProgress() bool { return HostChange() != nil }

func marked(path string) bool {
	_, err := os.Lstat(path)
	return !errors.Is(err, os.ErrNotExist)
}

func installRunning(marked func(string) bool) error {
	switch {
	case marked(PackageMarker):
		return errors.New("a Scuro package install is not finished. Wait for it, or run the same install again. See scuro help guide getting-started")
	case marked(SourceMarker):
		return errors.New("the Scuro installer is not finished. Wait for it, or run it again")
	case marked(UnfinishedMarker):
		return errors.New("the last Scuro install did not finish. Run the same install again. See scuro help guide getting-started")
	}
	return nil
}

func hostChange(marked func(string) bool) error {
	if err := installRunning(marked); err != nil {
		return err
	}
	if marked(PeerSetupMarker) {
		return errors.New("a change of the peering setting is not finished. Wait for it, then retry")
	}
	return nil
}
