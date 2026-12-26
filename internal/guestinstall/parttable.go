package guestinstall

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
)

// Partition is a byte range of a disk file that may hold a file system. A
// Size of 0 means the whole file, for a disk that has no partition table.
type Partition struct {
	Number       int
	Offset, Size int64
}

const (
	maxGPTEntries   = 256
	maxLogicalParts = 64
)

// ReadPartitions finds the partitions of a raw disk image by reading its GPT or
// MBR in user space. The host kernel is never asked to parse the table (a loop
// device is attached with --offset and --sizelimit instead of --partscan), so a
// crafted table cannot reach kernel code. Every range is checked to lie inside
// the file. A disk with no table is one partition that spans the whole file.
func ReadPartitions(r io.ReaderAt, size int64) ([]Partition, error) {
	for _, ss := range []int64{512, 4096} {
		parts, ok, err := readGPT(r, size, ss)
		if err != nil {
			return nil, err
		}
		if ok {
			return parts, nil
		}
	}
	parts, ok, err := readMBR(r, size)
	if err != nil {
		return nil, err
	}
	if ok {
		return parts, nil
	}
	return []Partition{{Number: 1}}, nil
}

func readGPT(r io.ReaderAt, size, ss int64) (parts []Partition, ok bool, err error) {
	hdr := make([]byte, ss)
	if size < 2*ss {
		return nil, false, nil
	}
	if _, err := r.ReadAt(hdr, ss); err != nil || string(hdr[:8]) != "EFI PART" {
		return nil, false, nil
	}
	le := binary.LittleEndian
	hsize := int64(le.Uint32(hdr[12:]))
	if hsize < 92 || hsize > ss {
		return nil, false, errors.New("the partition table is damaged (GPT header size)")
	}
	crc := le.Uint32(hdr[16:])
	chk := bytes.Clone(hdr[:hsize])
	clear(chk[16:20])
	if crc32.ChecksumIEEE(chk) != crc {
		return nil, false, errors.New("the partition table is damaged (GPT header checksum)")
	}
	lba, n, esize := le.Uint64(hdr[72:]), int64(le.Uint32(hdr[80:])), int64(le.Uint32(hdr[84:]))
	if n < 1 || n > maxGPTEntries || esize < 128 || esize > 512 || esize%8 != 0 {
		return nil, false, errors.New("the partition table is damaged (GPT entries)")
	}
	if lba > uint64(size/ss) || int64(lba)*ss+n*esize > size {
		return nil, false, errors.New("the partition table is damaged (GPT entries lie outside the disk)")
	}
	ents := make([]byte, n*esize)
	if _, err := r.ReadAt(ents, int64(lba)*ss); err != nil {
		return nil, false, fmt.Errorf("the partition table cannot be read: %w", err)
	}
	if crc32.ChecksumIEEE(ents) != le.Uint32(hdr[88:]) {
		return nil, false, errors.New("the partition table is damaged (GPT entries checksum)")
	}
	for i := int64(0); i < n; i++ {
		e := ents[i*esize : (i+1)*esize]
		if bytes.Equal(e[:16], make([]byte, 16)) {
			continue
		}
		first, last := le.Uint64(e[32:]), le.Uint64(e[40:])
		if first > last || last >= uint64(size/ss) {
			return nil, false, fmt.Errorf("the partition table is damaged (partition %d lies outside the disk)", i+1)
		}
		parts = append(parts, Partition{Number: int(i + 1), Offset: int64(first) * ss, Size: int64(last-first+1) * ss})
	}
	return parts, true, nil
}

func readMBR(r io.ReaderAt, size int64) (parts []Partition, ok bool, err error) {
	sec := make([]byte, 512)
	if size < 512 {
		return nil, false, nil
	}
	if _, err := r.ReadAt(sec, 0); err != nil || sec[510] != 0x55 || sec[511] != 0xaa {
		return nil, false, nil
	}
	le := binary.LittleEndian
	var ext int64 = -1
	for i := 0; i < 4; i++ {
		e := sec[446+16*i : 446+16*(i+1)]
		typ, start, n := e[4], int64(le.Uint32(e[8:])), int64(le.Uint32(e[12:]))
		switch {
		case typ == 0 || n == 0 || typ == 0xee:
			continue
		case (start+n)*512 > size:
			return nil, false, fmt.Errorf("the partition table is damaged (partition %d lies outside the disk)", i+1)
		case isExtended(typ):
			if ext < 0 {
				ext = start
			}
		default:
			parts = append(parts, Partition{Number: i + 1, Offset: start * 512, Size: n * 512})
		}
	}
	if ext >= 0 {
		logical, err := readLogical(r, size, ext)
		if err != nil {
			return nil, false, err
		}
		parts = append(parts, logical...)
	}
	return parts, len(parts) > 0, nil
}

func isExtended(typ byte) bool { return typ == 0x05 || typ == 0x0f || typ == 0x85 }

// readLogical follows the chain of extended boot records. A loop or a chain
// that is too long ends the walk with an error.
func readLogical(r io.ReaderAt, size, base int64) ([]Partition, error) {
	le := binary.LittleEndian
	var parts []Partition
	seen := map[int64]bool{}
	for lba, i := base, 0; ; i++ {
		if i >= maxLogicalParts || seen[lba] || (lba+1)*512 > size {
			return nil, errors.New("the partition table is damaged (extended partitions)")
		}
		seen[lba] = true
		sec := make([]byte, 512)
		if _, err := r.ReadAt(sec, lba*512); err != nil || sec[510] != 0x55 || sec[511] != 0xaa {
			return nil, errors.New("the partition table is damaged (extended partitions)")
		}
		a, b := sec[446:462], sec[462:478]
		if n := int64(le.Uint32(a[12:])); a[4] != 0 && n > 0 && !isExtended(a[4]) {
			start := lba + int64(le.Uint32(a[8:]))
			if (start+n)*512 > size {
				return nil, errors.New("the partition table is damaged (logical partition lies outside the disk)")
			}
			parts = append(parts, Partition{Number: 5 + len(parts), Offset: start * 512, Size: n * 512})
		}
		next := int64(le.Uint32(b[8:]))
		if !isExtended(b[4]) || next == 0 {
			return parts, nil
		}
		lba = base + next
	}
}
