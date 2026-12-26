// Package vaultformat reads and writes the vault disk header.
package vaultformat

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

const PCR = 14

// The first HeaderSectors of the disk hold the header; the data (the
// encrypted or plain file system) follows.
const (
	HeaderSectors = 2048 // 1 MiB: keeps the data 4 KiB- and MiB-aligned
	HeaderSize    = 4096
	magic         = "SCUROVLT"
	version       = 1 // one sealed blob; written by agents that cannot take part in an upgrade
	versionNext   = 2 // a length and an optional second blob follow the first

	KindSealed = 1
	KindPlain  = 2
)

// Header is what the guest keeps at the start of the disk. It is not
// secret: a sealed blob is useless without this very TPM in the same state.
type Header struct {
	Kind uint32
	Blob []byte // sealed key (kind sealed)
	// Next is the same key sealed to another boot during an approved
	// upgrade. It stays beside Blob until a boot proves it opens.
	Next []byte
	// Upgradable is set by DecodeHeader when the header was written by an
	// agent that understands upgrades. A sealed blob opens only for the
	// agent it was sealed to, so this says the boot that can open Blob
	// will obey an upgrade disk instead of starting its workload.
	Upgradable bool
}

// room is what the blobs may fill between the fixed fields and the checksum.
const room = HeaderSize - 8 - 16 - 4 - sha256.Size

// encode lays the header out: magic, version, kind, PCR, blob length, blob,
// then a SHA-256 of all of that, padded with zeros to 4 KiB. The checksum
// catches a torn or damaged header; it is not a defence against the host.
func (h Header) Encode() ([]byte, error) {
	if h.Kind != KindSealed && h.Kind != KindPlain {
		return nil, fmt.Errorf("vault: unknown header kind %d", h.Kind)
	}
	if len(h.Blob)+len(h.Next) > room {
		return nil, errors.New("vault: sealed blob too large")
	}
	if len(h.Next) > 0 && (h.Kind != KindSealed || len(h.Blob) == 0) {
		return nil, errors.New("vault: only a sealed vault can hold a second key blob")
	}
	const v = versionNext
	b := make([]byte, 0, HeaderSize)
	b = append(b, magic...)
	b = binary.BigEndian.AppendUint32(b, v)
	b = binary.BigEndian.AppendUint32(b, h.Kind)
	b = binary.BigEndian.AppendUint32(b, PCR)
	b = binary.BigEndian.AppendUint32(b, uint32(len(h.Blob)))
	b = append(b, h.Blob...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(h.Next)))
	b = append(b, h.Next...)
	sum := sha256.Sum256(b)
	b = append(b, sum[:]...)
	return append(b, make([]byte, HeaderSize-len(b))...), nil
}

// ErrEmpty marks a disk that has never been set up (all zeros).
var ErrEmpty = errors.New("vault: not initialised")

// DecodeHeader reads a header. An all-zero block is ErrEmpty; any
// other block that is not a valid header is an error, and the caller must
// not format it: that could destroy a vault the host damaged.
func DecodeHeader(b []byte) (Header, error) {
	if len(b) < HeaderSize {
		return Header{}, errors.New("vault: short header")
	}
	b = b[:HeaderSize]
	if bytes.Equal(b, make([]byte, HeaderSize)) {
		return Header{}, ErrEmpty
	}
	if string(b[:8]) != magic {
		return Header{}, errors.New("vault: the disk does not hold a Scuro vault (wrong magic). Refusing to format it")
	}
	be := binary.BigEndian
	v := be.Uint32(b[8:])
	if v != version && v != versionNext {
		return Header{}, fmt.Errorf("vault: header version %d is not supported by this agent", v)
	}
	h := Header{Kind: be.Uint32(b[12:]), Upgradable: v == versionNext}
	if pcr := be.Uint32(b[16:]); pcr != PCR {
		return Header{}, fmt.Errorf("vault: sealed to PCR %d, this agent uses %d", pcr, PCR)
	}
	bad := errors.New("vault: bad header length")
	n := int(be.Uint32(b[20:]))
	end := 24 + n
	if n < 0 || end+sha256.Size > HeaderSize {
		return Header{}, bad
	}
	next := 0
	if v == versionNext {
		if end+4+sha256.Size > HeaderSize {
			return Header{}, bad
		}
		next = int(be.Uint32(b[end:]))
		if next < 0 || (next > 0 && n == 0) || end+4+next+sha256.Size > HeaderSize {
			return Header{}, bad
		}
		end += 4 + next
	}
	sum := sha256.Sum256(b[:end])
	if !bytes.Equal(sum[:], b[end:end+sha256.Size]) {
		return Header{}, errors.New("vault: header checksum differs (damaged). Refusing to format the disk")
	}
	h.Blob = append([]byte(nil), b[24:24+n]...)
	if next > 0 {
		h.Next = append([]byte(nil), b[end-next:end]...)
		if h.Kind != KindSealed {
			return Header{}, errors.New("vault: only a sealed vault can hold a second key blob")
		}
	}
	if h.Kind != KindSealed && h.Kind != KindPlain {
		return Header{}, fmt.Errorf("vault: unknown header kind %d", h.Kind)
	}
	return h, nil
}
