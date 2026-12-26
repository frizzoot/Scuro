package agent

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

// firmwarePathParam is the kernel firmware loader's extra search directory.
const firmwarePathParam = "/sys/module/firmware_class/parameters/path"

// MountDriver mounts the GPU driver volume, when the host attached one, and
// points the kernel's firmware loader at it. It returns nil when there is
// none. The volume is read-only and dm-verity checked; its programs may run
// (the vendor's tools and libraries live there) but nothing on it is setuid
// and it holds no device nodes.
func MountDriver(cmdline string) (*Driver, error) {
	vols, err := ParseVolumes(cmdline)
	if err != nil {
		return nil, err
	}
	for _, v := range vols {
		if v.Mount != DriverMount {
			continue
		}
		dev, err := findDM("vol-" + v.Name)
		if err != nil {
			return nil, fmt.Errorf("GPU driver %s: %w", v.Name, err)
		}
		if err := os.MkdirAll(DriverMount, 0o755); err != nil && !errors.Is(err, syscall.EROFS) {
			return nil, err
		}
		if err := syscall.Mount(dev, DriverMount, "erofs", syscall.MS_RDONLY|syscall.MS_NOSUID|syscall.MS_NODEV, ""); err != nil {
			return nil, fmt.Errorf("mount GPU driver %s at %s: %w (the image may predate GPU driver volumes. Rebuild it)", v.Name, DriverMount, err)
		}
		data, err := os.ReadFile(DriverManifestPath)
		if err != nil {
			return nil, fmt.Errorf("GPU driver %s: %w", v.Name, err)
		}
		d, err := ParseDriver(data, kernelSHAFromCmdline(cmdline))
		if err != nil {
			return nil, err
		}
		if err := setFirmwarePath(driverFirmware); err != nil {
			return nil, fmt.Errorf("GPU driver: set the firmware path: %w", err)
		}
		Logf("mounted GPU driver %s (%s %s)", v.Name, d.Vendor, d.Driver)
		return d, nil
	}
	return nil, nil
}

// setFirmwarePath points the kernel's firmware loader at dir. /sys is
// read-only in the guest, so it is opened for writing just for this one
// parameter and closed again, before any workload exists.
func setFirmwarePath(dir string) error {
	const ro = syscall.MS_RDONLY | nosuidNodevNoexec
	if err := syscall.Mount("", "/sys", "", syscall.MS_REMOUNT|nosuidNodevNoexec, ""); err != nil {
		return fmt.Errorf("remount /sys writable: %w", err)
	}
	werr := os.WriteFile(firmwarePathParam, []byte(dir), 0)
	if err := syscall.Mount("", "/sys", "", syscall.MS_REMOUNT|ro, ""); err != nil {
		return fmt.Errorf("remount /sys read-only: %w", err)
	}
	return werr
}

// LinkDriver makes the driver's libraries and tools part of a machine's
// own system, after the switch to it: the dynamic linker finds the
// libraries and nvidia-smi is on the PATH. It is redone on every start, so
// the machine always uses the driver its policy names, and a newer driver
// volume needs no change inside the machine.
func LinkDriver() error {
	conf := "/etc/ld.so.conf.d/scuro-driver.conf"
	if err := os.MkdirAll(filepath.Dir(conf), 0o755); err != nil {
		return err
	}
	if err := writeReplace(conf, []byte("# Written by Scuro at every start: the GPU driver of this machine's policy.\n"+driverLib+"\n"), 0o644); err != nil {
		return err
	}
	bins, _ := filepath.Glob(driverBin + "/*")
	if err := os.MkdirAll("/usr/local/bin", 0o755); err != nil {
		return err
	}
	for _, b := range bins {
		link := filepath.Join("/usr/local/bin", filepath.Base(b))
		if st, err := os.Lstat(link); err == nil && st.Mode()&os.ModeSymlink == 0 {
			continue // the machine's own program of that name wins
		}
		os.Remove(link)
		if err := os.Symlink(b, link); err != nil {
			return err
		}
	}
	for _, ldconfig := range []string{"/usr/sbin/ldconfig", "/sbin/ldconfig"} {
		if _, err := os.Stat(ldconfig); err == nil {
			cmd := exec.Command(ldconfig)
			cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
			if err := runChild(cmd); err != nil {
				return fmt.Errorf("ldconfig: %w", err)
			}
			return nil
		}
	}
	return errors.New("the machine has no ldconfig, so it cannot find the GPU driver's libraries")
}

// writeReplace writes a file through a temporary name in the same directory.
// The temporary file is always new, so a link left at its name by the
// machine's own users is never written through.
func writeReplace(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".scuro-new"
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
