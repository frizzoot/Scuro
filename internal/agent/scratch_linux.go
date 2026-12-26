package agent

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"scuro/internal/secret"
)

const dmControl = "/dev/mapper/control"

// openDMControl opens the device-mapper control node, creating it from sysfs
// if devtmpfs has not.
func openDMControl() (*os.File, error) {
	f, err := os.OpenFile(dmControl, os.O_RDWR|syscall.O_CLOEXEC, 0)
	if err == nil || !errors.Is(err, os.ErrNotExist) {
		return f, err
	}
	b, err := os.ReadFile("/sys/class/misc/device-mapper/dev")
	if err != nil {
		return nil, fmt.Errorf("no device-mapper in the guest kernel: %w", err)
	}
	ma, mi, err := parseDevNum(string(b))
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(dmControl), 0o755); err != nil {
		return nil, err
	}
	dev := int(ma<<8 | mi&0xff | (mi&^0xff)<<12)
	if err := syscall.Mknod(dmControl, syscall.S_IFCHR|0o600, dev); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	return os.OpenFile(dmControl, os.O_RDWR|syscall.O_CLOEXEC, 0)
}

func dmIoctl(f *os.File, cmd uint32, buf []byte) error {
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), dmIoctlNum(cmd), uintptr(unsafe.Pointer(&buf[0])))
	if e != 0 {
		return e
	}
	return nil
}

// openCrypt maps an encrypted view of disk (e.g. /dev/vdb) with a fresh
// random key and returns its /dev/dm-N path. The key exists only in this
// function's buffers, which are wiped, and in the guest kernel.
func openCrypt(disk string) (string, error) {
	kbuf, err := secret.New(scratchKeySize) // locked, never swapped or dumped
	if err != nil {
		return "", err
	}
	defer kbuf.Destroy()
	key := kbuf.Bytes()
	// getrandom(2): blocks until the guest kernel's pool is seeded.
	if _, err := rand.Read(key); err != nil {
		return "", fmt.Errorf("random key: %w", err)
	}
	return openMapped(scratchDMName, disk, 0, func(ma, mi uint32, sectors uint64) (string, []byte, error) {
		p, err := cryptParamsAt(key, ma, mi, 0, sectors)
		return "crypt", p, err
	})
}

// openMapped maps the part of disk that starts start sectors in as the
// device-mapper device name, with the target type and parameters that build
// makes for the disk's device number and the length of the part. It returns
// the /dev/dm-N path. The parameters may hold a key: they are wiped here.
func openMapped(name, disk string, start uint64, build func(major, minor uint32, sectors uint64) (string, []byte, error)) (string, error) {
	base := filepath.Base(disk)
	devB, err := os.ReadFile("/sys/block/" + base + "/dev")
	if err != nil {
		return "", err
	}
	ma, mi, err := parseDevNum(string(devB))
	if err != nil {
		return "", err
	}
	sizeB, err := os.ReadFile("/sys/block/" + base + "/size")
	if err != nil {
		return "", err
	}
	total, err := strconv.ParseUint(strings.TrimSpace(string(sizeB)), 10, 64)
	if err != nil || total <= start {
		return "", fmt.Errorf("bad size for %s", disk)
	}
	sectors := total - start
	target, params, err := build(ma, mi, sectors)
	if err != nil {
		return "", err
	}
	defer wipe(params)

	ctl, err := openDMControl()
	if err != nil {
		return "", err
	}
	defer ctl.Close()

	create, err := dmBuffer(name, 0, "", 0, nil)
	if err != nil {
		return "", err
	}
	if err := dmIoctl(ctl, dmDevCreate, create); err != nil {
		return "", fmt.Errorf("dm create: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			if rm, err := dmBuffer(name, 0, "", 0, nil); err == nil {
				dmIoctl(ctl, dmDevRemove, rm)
			}
		}
	}()
	load, err := dmBuffer(name, dmSecureDataFlag, target, sectors, params)
	if err != nil {
		return "", err
	}
	err = dmIoctl(ctl, dmTableLoad, load)
	wipe(load)
	if err != nil {
		return "", fmt.Errorf("dm %s table load: %w (the guest kernel needs CONFIG_DM_CRYPT and CONFIG_CRYPTO_XTS. Rebuild it, see docs/kernel.md)", target, err)
	}
	resume, err := dmBuffer(name, 0, "", 0, nil)
	if err != nil {
		return "", err
	}
	if err := dmIoctl(ctl, dmDevSuspend, resume); err != nil {
		return "", fmt.Errorf("dm resume: %w", err)
	}
	// devtmpfs adds the node as the device appears; allow it a moment.
	for i := 0; ; i++ {
		dev, err := findDM(name)
		if err == nil {
			if _, err = os.Stat(dev); err == nil {
				ok = true
				return dev, nil
			}
		}
		if i == 50 {
			return "", fmt.Errorf("dm device %s did not appear: %w", name, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// logCryptoDriver says which implementation encrypts the scratch disk, so
// the console shows whether the CPU's AES instructions are used.
func logCryptoDriver() {
	f, err := os.Open("/proc/crypto")
	if err != nil {
		return
	}
	defer f.Close()
	d := cryptoDriver(f, "xts(aes)")
	switch {
	case d == "":
		Logf("scratch: encrypted (%s, AES-256, key in guest memory only)", scratchCipher)
	case strings.Contains(d, "generic"):
		Logf("scratch: encrypted (%s via %s; WARNING: no AES CPU instructions, this is slow)", scratchCipher, d)
	default:
		Logf("scratch: encrypted (%s via %s, AES-256, key in guest memory only)", scratchCipher, d)
	}
}
