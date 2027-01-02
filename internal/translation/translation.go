// Package translation describes images whose programs are for another processor
// than the VM. The kernel and the guest agent are for the VM. A translator in the
// image runs the other programs, and the agent tells the kernel to use it.
//
// Only programs for 64-bit ARM in an x86-64 VM are possible. This is not an ARM
// computer: the kernel and the devices are those of the VM.
package translation

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"

	"scuro/internal/strictjson"
)

// Path is the file in the image that tells the guest agent about the translator.
// Only the host writes it, together with the agent.
const Path = "usr/lib/scuro/translation.json"

// MaxSize bounds the file.
const MaxSize = 4 << 10

// Arch is the processor of the programs, as Go and Debian name it.
const Arch = "arm64"

// Package is the Debian package of the translator, and Interpreter its program.
// The program has no dependencies, so it also runs in a directory of its own.
const (
	Package     = "qemu-user"
	Program     = "qemu-aarch64"
	Interpreter = "/usr/bin/" + Program
)

// name is the entry in the list of the kernel. Debian's tools look for this one.
const name = "qemu-aarch64"

// An ELF program or library for 64-bit ARM, as in the package of Debian. The kernel
// reads these escapes.
const (
	magic = `\x7f\x45\x4c\x46\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\xb7\x00`
	mask  = `\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff`
)

// Registration is the line for the kernel, up to the path of the translator. Flags
// follows the path: the kernel opens the translator once, so that it also works in
// another root, opens each program for it, and passes the name that the caller gave.
const (
	Registration = ":" + name + ":M::" + magic + ":" + mask + ":"
	Flags        = ":OPF"
)

// Env makes the translator show its programs a processor without pointer
// authentication. Debian's programs use that for each function call, and to
// translate it makes Python and git about two times slower.
const Env = "QEMU_CPU=neoverse-n1"

// Supports reports whether programs for arch can run in a VM for host.
func Supports(host, arch string) bool { return host == "amd64" && arch == Arch }

// File is what Path contains.
type File struct {
	Version     int    `json:"version"`
	Programs    string `json:"programs"`    // the processor of the programs
	Interpreter string `json:"interpreter"` // the translator in the image
	SHA256      string `json:"sha256"`      // of the translator
}

var hashRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// maxInterpreter bounds the translator. The one of Debian 13 has 17 MB.
const maxInterpreter = 64 << 20

// Marker checks the translator of an image and returns what Path must contain.
func Marker(programs string, interpreter *io.SectionReader) ([]byte, error) {
	if programs != Arch {
		return nil, fmt.Errorf("translation: unknown programs %q", programs)
	}
	sum, err := Digest(interpreter, interpreter.Size())
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(File{Version: 1, Programs: programs, Interpreter: Interpreter, SHA256: sum})
	return append(data, '\n'), err
}

// Digest returns the SHA-256 of a translator. It refuses a program that is not for
// the VM, and one that needs a library: the image has only ARM libraries.
func Digest(r io.ReaderAt, size int64) (string, error) {
	if size > maxInterpreter {
		return "", errors.New("translation: the translator is too large")
	}
	if err := checkStatic(r); err != nil {
		return "", fmt.Errorf("translation: the translator is not usable: %w", err)
	}
	h := sha256.New()
	if n, err := io.Copy(h, io.NewSectionReader(r, 0, size)); err != nil || n != size {
		return "", errors.Join(errors.New("translation: cannot read the translator"), err)
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// checkStatic reads the header of a 64-bit x86 ELF program. The package debug/elf is
// not made for files from others.
func checkStatic(r io.ReaderAt) error {
	const (
		x86, loader              = 62, 3 // EM_X86_64, PT_INTERP
		headerSize, programsSize = 64, 56
	)
	var h [headerSize]byte
	if _, err := r.ReadAt(h[:], 0); err != nil {
		return err
	}
	le := binary.LittleEndian
	kind, count := le.Uint16(h[16:]), int64(le.Uint16(h[56:]))
	if string(h[:7]) != "\x7fELF\x02\x01\x01" || kind != 2 && kind != 3 || le.Uint16(h[18:]) != x86 {
		return errors.New("it is not an x86-64 program")
	}
	offset := le.Uint64(h[32:])
	if le.Uint16(h[54:]) != programsSize || count == 0 || count > 64 || offset > maxInterpreter {
		return errors.New("its header is not valid")
	}
	table := make([]byte, count*programsSize)
	if _, err := r.ReadAt(table, int64(offset)); err != nil {
		return err
	}
	for i := int64(0); i < count; i++ {
		if le.Uint32(table[i*programsSize:]) == loader {
			return errors.New("it needs shared libraries")
		}
	}
	return nil
}

// Parse reads and checks the file. An image has one from the same Scuro as its
// agent, so nothing in it can be new.
func Parse(data []byte) (*File, error) {
	if len(data) > MaxSize {
		return nil, errors.New("translation: the file is too large")
	}
	var f File
	if err := strictjson.StoredVersion(data, &f, "version", 1); err != nil {
		return nil, fmt.Errorf("translation: %w", err)
	}
	if f.Version != 1 || f.Programs != Arch || f.Interpreter != Interpreter || !hashRE.MatchString(f.SHA256) {
		return nil, errors.New("translation: unknown programs or translator")
	}
	return &f, nil
}
