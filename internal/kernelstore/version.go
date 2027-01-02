package kernelstore

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Architectures of guest kernels, as Go names them.
const (
	amd64 = "amd64"
	arm64 = "arm64"
)

// maxImage limits how much of a compressed ARM kernel is unpacked. The CPU
// kernel is about 12 MiB.
const maxImage = 256 << 20

// knownArchitecture: there is no GPU kernel for ARM.
func knownArchitecture(arch, kind string) bool {
	return arch == amd64 || arch == arm64 && kind == "cpu"
}

// BootImage is the kernel file in a finished build directory. The directory has the
// kernel of one architecture. Without one, the result is the path for x86-64.
func BootImage(build string) string {
	arm := filepath.Join(build, "arch", "arm64", "boot", "Image.gz")
	if _, err := os.Lstat(arm); err == nil {
		return arm
	}
	return filepath.Join(build, "arch", "x86", "boot", "bzImage")
}

// Version reads the version text in a kernel file. The file is only read, and
// it can come from anywhere. The text is information. It does not say that the
// file is complete, or who made it.
func Version(r io.ReaderAt) (string, error) {
	version, _, err := identify(r, false)
	return version, err
}

// identify reads the version and the architecture of a kernel file. With whole,
// it also checks that a compressed kernel is complete and has one version only.
func identify(r io.ReaderAt, whole bool) (version, arch string, err error) {
	var magic [2]byte
	if _, err := r.ReadAt(magic[:], 0); err == nil && magic == [2]byte{0x1f, 0x8b} {
		version, err = armVersion(r, whole)
		return version, arm64, err
	}
	version, err = x86Version(r)
	return version, amd64, err
}

// x86Version uses the boot header, which has the place of the version.
func x86Version(r io.ReaderAt) (string, error) {
	hdr := make([]byte, 0x210)
	if _, err := r.ReadAt(hdr, 0); err != nil || string(hdr[0x202:0x206]) != "HdrS" {
		return "", errors.New("not a Linux kernel boot image")
	}
	off := int64(binary.LittleEndian.Uint16(hdr[0x20e:0x210]))
	if off == 0 {
		return "", errors.New("kernel boot image has no version")
	}
	b := make([]byte, 128)
	n, _ := r.ReadAt(b, off+0x200)
	return versionWord(b[:n])
}

// armVersion unpacks an Image.gz up to the text that Linux prints when it
// starts. The boot header of ARM has no version. Other text can look like the
// start of it, so the search goes on until there is a usable version. With
// whole, it goes on to the end, where the checksum of the file is.
func armVersion(r io.ReaderAt, whole bool) (version string, err error) {
	z, err := gzip.NewReader(io.NewSectionReader(r, 0, maxKernel))
	if err != nil {
		return "", errors.New("not a Linux kernel boot image")
	}
	defer z.Close()
	limited := &io.LimitedReader{R: z, N: maxImage}
	b := bufio.NewReaderSize(limited, 1<<16)
	if hdr, err := b.Peek(64); err != nil || string(hdr[56:60]) != "ARM\x64" {
		return "", errors.New("not a Linux kernel boot image for 64-bit ARM")
	}
	banner := []byte("Linux version ")
	var bad error // from a text that has no usable version
	for {
		// One window at a time. It keeps enough of its end for a text that goes
		// on in the next one.
		window, err := b.Peek(b.Size())
		for at := 0; ; {
			i := bytes.Index(window[at:], banner)
			if i < 0 {
				break
			}
			at += i + len(banner)
			if at+128 > len(window) && err == nil {
				break // read on first
			}
			if at < len(window) && window[at] >= '0' && window[at] <= '9' {
				v, err := versionWord(window[at:min(at+128, len(window))])
				switch {
				case err != nil:
					bad = err
				case !whole:
					return v, nil
				case version != "" && v != version:
					return "", fmt.Errorf("kernel boot image has two versions, %s and %s", version, v)
				default:
					version = v
				}
			}
		}
		if err == io.EOF {
			switch {
			case whole && limited.N <= 0:
				return "", errors.New("kernel boot image is too large")
			case version != "":
				return version, nil
			case bad != nil:
				return "", bad
			}
			return "", errors.New("kernel boot image has no version")
		}
		if err != nil {
			return "", fmt.Errorf("cannot unpack the kernel boot image: %w", err)
		}
		// A text in this end was not read yet, because it can go on.
		if _, err := b.Discard(len(window) - len(banner) - 128); err != nil {
			return "", err
		}
	}
}

// versionWord is the text up to the first space.
func versionWord(b []byte) (string, error) {
	if end := bytes.IndexByte(b, 0); end >= 0 {
		b = b[:end]
	}
	word, _, _ := strings.Cut(string(b), " ")
	if word == "" || len(word) > 80 {
		return "", errors.New("the kernel boot image has no valid version")
	}
	for _, r := range word {
		if r < 0x21 || r > 0x7e {
			return "", errors.New("invalid kernel version text")
		}
	}
	return word, nil
}

// checkConfigVersion compares an ARM kernel with the title that Linux writes in
// its configuration. The bundles for x86-64 are older than this check.
func checkConfigVersion(config []byte, version, arch string) error {
	if arch != arm64 {
		return nil
	}
	number, _, _ := strings.Cut(version, "-")
	if title := "# Linux/arm64 " + number + " Kernel Configuration\n"; !bytes.Contains(config, []byte(title)) {
		return fmt.Errorf("kernel: the configuration is not that of Linux %s for ARM", number)
	}
	return nil
}
