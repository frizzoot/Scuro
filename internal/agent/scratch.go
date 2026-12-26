package agent

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"scuro/internal/secret"
)

// Scratch disk modes, from scuro.scratch= on the kernel command line. The
// helper sets it; these must match internal/vm.
const (
	scratchCmdlineKey = "scuro.scratch"
	ScratchEncrypt    = "encrypt"
	ScratchPlain      = "plain"
)

// ParseScratchMode returns the scratch disk mode the host asked for. Anything
// but an explicit "plain" means encrypt, so a missing or garbled value fails
// safe.
func ParseScratchMode(cmdline string) string {
	mode := ScratchEncrypt
	for _, f := range strings.Fields(cmdline) {
		if v, ok := strings.CutPrefix(f, scratchCmdlineKey+"="); ok {
			mode = ScratchEncrypt
			if v == ScratchPlain {
				mode = ScratchPlain
			}
		}
	}
	return mode
}

// Scratch encryption: AES-256 in XTS mode (two 256-bit keys), the dm-crypt
// and LUKS2 default. The key is drawn from the guest kernel's random pool on
// every boot and only ever lives in guest memory, so once the VM is gone the
// host's scratch file is unreadable.
const (
	scratchCipher  = "aes-xts-plain64"
	scratchKeySize = 64
	scratchDMName  = "scuro-scratch"
)

// cryptParamsAt builds the dm-crypt table parameters for the given range.
// The caller can wipe the returned bytes. A vault keeps its header before start.
func cryptParamsAt(key []byte, devMajor, devMinor uint32, start, sectors uint64) ([]byte, error) {
	if len(key) != scratchKeySize {
		return nil, fmt.Errorf("scratch: key must be %d bytes", scratchKeySize)
	}
	opts := []string{"no_read_workqueue", "no_write_workqueue"}
	if sectors%8 == 0 && start%8 == 0 {
		opts = append(opts, "sector_size:4096")
	}
	// "<cipher> <key hex> <iv_offset> <dev> <start> <#opts> <opts...>"
	p := make([]byte, 0, 256)
	p = append(p, scratchCipher+" "...)
	p = hex.AppendEncode(p, key)
	p = fmt.Appendf(p, " 0 %d:%d %d %d %s", devMajor, devMinor, start, len(opts), strings.Join(opts, " "))
	return p, nil
}

// Device-mapper ioctl interface (include/uapi/linux/dm-ioctl.h). The Go
// standard library has no wrapper, so the structs are laid out by hand.
const (
	dmHeaderSize = 312 // sizeof(struct dm_ioctl)
	dmSpecSize   = 40  // sizeof(struct dm_target_spec)
	dmNameLen    = 128

	dmDevCreate  = 3
	dmDevRemove  = 4
	dmDevSuspend = 6
	dmTableLoad  = 9

	// dmSecureDataFlag asks the kernel to wipe its copy of the ioctl buffer,
	// which holds the key.
	dmSecureDataFlag = 1 << 15
)

// dmIoctlNum is _IOWR(0xfd, cmd, struct dm_ioctl).
func dmIoctlNum(cmd uint32) uintptr {
	return uintptr(3<<30 | dmHeaderSize<<16 | 0xfd<<8 | cmd)
}

// dmBuffer lays out a dm_ioctl header for the named device, followed by an
// optional single target (type and params). The buffer is padded so the
// kernel has room to write its reply.
func dmBuffer(name string, flags uint32, target string, length uint64, params []byte) ([]byte, error) {
	if name == "" || len(name) >= dmNameLen {
		return nil, errors.New("dm: bad device name")
	}
	size := dmHeaderSize
	if target != "" {
		size += dmSpecSize + len(params) + 1
	}
	size = (size + 7) &^ 7
	if size < 4096 {
		size = 4096
	}
	b := make([]byte, size)
	le := binary.LittleEndian // dm ioctls are native-endian; Scuro guests are amd64/arm64
	le.PutUint32(b[0:], 4)    // version 4.0.0: any 4.x kernel accepts it
	le.PutUint32(b[12:], uint32(size))
	le.PutUint32(b[16:], dmHeaderSize)
	le.PutUint32(b[28:], flags)
	copy(b[48:48+dmNameLen], name)
	if target != "" {
		if len(target) >= 16 {
			return nil, errors.New("dm: bad target type")
		}
		le.PutUint32(b[20:], 1) // target_count
		spec := b[dmHeaderSize:]
		le.PutUint64(spec[0:], 0)                                        // sector_start
		le.PutUint64(spec[8:], length)                                   // length in 512-byte sectors
		le.PutUint32(spec[20:], uint32((dmSpecSize+len(params)+1+7)&^7)) // next
		copy(spec[24:40], target)
		copy(spec[dmSpecSize:], params) // NUL follows: the buffer is zeroed
	}
	return b, nil
}

// wipe zeroes a buffer that held key material.
func wipe(b []byte) { secret.Wipe(b) }

// parseDevNum reads "MAJOR:MINOR" as found in /sys/block/X/dev.
func parseDevNum(s string) (uint32, uint32, error) {
	a, b, ok := strings.Cut(strings.TrimSpace(s), ":")
	ma, err1 := strconv.ParseUint(a, 10, 32)
	mi, err2 := strconv.ParseUint(b, 10, 32)
	if !ok || err1 != nil || err2 != nil {
		return 0, 0, fmt.Errorf("bad device number %q", s)
	}
	return uint32(ma), uint32(mi), nil
}

// cryptoDriver returns the highest-priority driver /proc/crypto lists for an
// algorithm, e.g. "xts-aes-aesni" for "xts(aes)", so the log shows whether
// the CPU's AES instructions are in use.
func cryptoDriver(r io.Reader, alg string) string {
	best, bestPrio := "", -1
	var name, driver string
	prio := 0
	flush := func() {
		if name == alg && prio > bestPrio {
			best, bestPrio = driver, prio
		}
		name, driver, prio = "", "", 0
	}
	s := bufio.NewScanner(r)
	for s.Scan() {
		k, v, ok := strings.Cut(s.Text(), ":")
		if !ok {
			flush()
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "name":
			name = v
		case "driver":
			driver = v
		case "priority":
			prio, _ = strconv.Atoi(v)
		}
	}
	flush()
	return best
}
