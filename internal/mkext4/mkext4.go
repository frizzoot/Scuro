// Package mkext4 writes an empty ext4-compatible file system onto a device or
// file, with no external tools. The guest agent uses it for the scratch and
// vault disks when the image has no mkfs.ext4 of its own (minimal container
// images, for example).
//
// What it makes is deliberately plain: 4 KiB blocks, 128-byte inodes,
// block-mapped files (no extents), no journal, no checksums, sparse
// superblock backups, a root directory owned by the given user and a
// lost+found. The kernel's ext4 driver mounts that as ext4. mke2fs makes a
// richer file system; this one needs no other program.
//
// Every metadata block is written, so the result does not depend on what the
// device held before (a fresh dm-crypt device reads back as noise).
package mkext4

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	blockSize      = 4096
	inodeSize      = 128
	blocksPerGroup = blockSize * 8 // one bitmap block
	firstIno       = 11
	rootIno        = 2
	lostFoundIno   = 11
	gdSize         = 32
	minBlocks      = 128

	incompatFiletype = 0x2
	roSparseSuper    = 0x1
	roLargeFile      = 0x2
)

var le = binary.LittleEndian

// Device is what Make writes to. *os.File satisfies it.
type Device interface {
	io.WriterAt
	io.Seeker
}

// Options set the file system's owner and label.
type Options struct {
	UID, GID int    // owner of the root directory
	Label    string // up to 16 bytes; may be empty
}

type layout struct {
	blocks, groups, ipg uint32
	gdtBlocks, itBlocks uint32
	bytesPerInode       uint32
}

// groupLength is the number of blocks in group g.
func (l layout) groupLength(g uint32) uint32 {
	if g == l.groups-1 {
		return l.blocks - g*blocksPerGroup
	}
	return blocksPerGroup
}

func hasBackup(g uint32) bool {
	if g <= 1 {
		return true
	}
	for _, p := range []uint32{3, 5, 7} {
		for n := p; n <= g; n *= p {
			if n == g {
				return true
			}
		}
	}
	return false
}

// metaBlocks is how many blocks at the start of group g hold the superblock
// and descriptor copies (zero where there is no backup).
func (l layout) superBlocks(g uint32) uint32 {
	if hasBackup(g) {
		return 1 + l.gdtBlocks
	}
	return 0
}

func (l layout) overhead(g uint32) uint32 { return l.superBlocks(g) + 2 + l.itBlocks }

func plan(size int64) (layout, error) {
	var l layout
	nb := size / blockSize
	if nb < minBlocks {
		return l, fmt.Errorf("mkext4: %d bytes is too small", size)
	}
	if nb > 1<<31 {
		return l, errors.New("mkext4: device too large")
	}
	l.blocks = uint32(nb)
	l.bytesPerInode = 16384
	if size > 16<<30 {
		l.bytesPerInode = 65536
	}
	l.ipg = blocksPerGroup * blockSize / l.bytesPerInode
	// Whole inode-table blocks.
	per := uint32(blockSize / inodeSize)
	l.ipg -= l.ipg % per
	l.itBlocks = l.ipg / per
	l.groups = (l.blocks + blocksPerGroup - 1) / blocksPerGroup
	l.gdtBlocks = (l.groups*gdSize + blockSize - 1) / blockSize
	// A last group too small to hold its own metadata is dropped.
	if last := l.groups - 1; last > 0 && l.groupLength(last) < l.overhead(last)+8 {
		l.blocks -= l.groupLength(last)
		l.groups--
		l.gdtBlocks = (l.groups*gdSize + blockSize - 1) / blockSize
	}
	if l.groupLength(0) < l.overhead(0)+4 {
		return l, errors.New("mkext4: device too small for the file system's own tables")
	}
	return l, nil
}

// Make writes the file system. size is the device size in bytes.
func Make(dev Device, opt Options) error {
	size, err := dev.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	l, err := plan(size)
	if err != nil {
		return err
	}
	if opt.UID < 0 || opt.GID < 0 || opt.UID > 0xffffffff || opt.GID > 0xffffffff {
		return errors.New("mkext4: bad owner")
	}
	if len(opt.Label) > 16 {
		return errors.New("mkext4: label longer than 16 bytes")
	}
	now := uint32(time.Now().Unix())
	zeroChunk := make([]byte, max(1, min(int(l.itBlocks), 256))*blockSize)
	w := func(block uint32, b []byte) error {
		_, err := dev.WriteAt(b, int64(block)*blockSize)
		return err
	}

	// Group 0 holds the root directory and lost+found, right after its tables.
	rootBlock := l.overhead(0)
	lfBlock := rootBlock + 1

	type gd struct {
		bbm, ibm, itab       uint32
		freeB, freeI, dirs16 uint16
	}
	gds := make([]gd, l.groups)
	var totalFreeB, totalFreeI uint32
	for g := uint32(0); g < l.groups; g++ {
		start := g * blocksPerGroup
		n := l.groupLength(g)
		first := start + l.superBlocks(g)
		d := gd{bbm: first, ibm: first + 1, itab: first + 2}
		used := l.overhead(g)
		freeI := l.ipg
		if g == 0 {
			used += 2 // root and lost+found blocks
			freeI -= firstIno
			d.dirs16 = 2
		}
		d.freeB, d.freeI = uint16(n-used), uint16(freeI)
		gds[g] = d
		totalFreeB += n - used
		totalFreeI += freeI

		// Block bitmap.
		bm := make([]byte, blockSize)
		set := func(i uint32) { bm[i/8] |= 1 << (i % 8) }
		for i := uint32(0); i < used; i++ {
			set(i)
		}
		for i := n; i < blocksPerGroup; i++ {
			set(i)
		}
		if err := w(d.bbm, bm); err != nil {
			return err
		}
		// Inode bitmap: used inodes, then the padding bits.
		ib := make([]byte, blockSize)
		iset := func(i uint32) { ib[i/8] |= 1 << (i % 8) }
		if g == 0 {
			for i := uint32(0); i < firstIno; i++ {
				iset(i)
			}
		}
		for i := l.ipg; i < blockSize*8; i++ {
			iset(i)
		}
		if err := w(d.ibm, ib); err != nil {
			return err
		}
		// Inode table, zeroed in contiguous chunks to minimize block I/O syscalls.
		for b := uint32(0); b < l.itBlocks; {
			nblocks := min(l.itBlocks-b, uint32(len(zeroChunk)/blockSize))
			if err := w(d.itab+b, zeroChunk[:int(nblocks)*blockSize]); err != nil {
				return err
			}
			b += nblocks
		}
	}

	// Root directory and lost+found.
	if err := w(rootBlock, dirBlock([]dirent{{rootIno, 2, "."}, {rootIno, 2, ".."}, {lostFoundIno, 2, "lost+found"}})); err != nil {
		return err
	}
	if err := w(lfBlock, dirBlock([]dirent{{lostFoundIno, 2, "."}, {rootIno, 2, ".."}})); err != nil {
		return err
	}
	itab := gds[0].itab
	writeInode := func(ino uint32, mode uint16, uid, gid uint32, links uint16, block uint32) error {
		b := make([]byte, inodeSize)
		le.PutUint16(b[0:], mode)
		le.PutUint16(b[2:], uint16(uid))
		le.PutUint32(b[4:], blockSize)
		le.PutUint32(b[8:], now)
		le.PutUint32(b[12:], now)
		le.PutUint32(b[16:], now)
		le.PutUint16(b[24:], uint16(gid))
		le.PutUint16(b[26:], links)
		le.PutUint32(b[28:], blockSize/512)
		le.PutUint32(b[40:], block) // i_block[0]
		le.PutUint16(b[120:], uint16(uid>>16))
		le.PutUint16(b[122:], uint16(gid>>16))
		off := int64(itab)*blockSize + int64(ino-1)*inodeSize
		_, err := dev.WriteAt(b, off)
		return err
	}
	if err := writeInode(rootIno, 0o40755, uint32(opt.UID), uint32(opt.GID), 3, rootBlock); err != nil {
		return err
	}
	if err := writeInode(lostFoundIno, 0o40700, 0, 0, 2, lfBlock); err != nil {
		return err
	}

	// Superblock and group descriptors, with a copy in every backup group.
	sb := make([]byte, blockSize)
	s := sb[1024:]
	le.PutUint32(s[0x00:], l.groups*l.ipg)
	le.PutUint32(s[0x04:], l.blocks)
	le.PutUint32(s[0x0C:], totalFreeB)
	le.PutUint32(s[0x10:], totalFreeI)
	le.PutUint32(s[0x18:], 2) // 4096-byte blocks
	le.PutUint32(s[0x1C:], 2)
	le.PutUint32(s[0x20:], blocksPerGroup)
	le.PutUint32(s[0x24:], blocksPerGroup)
	le.PutUint32(s[0x28:], l.ipg)
	le.PutUint32(s[0x30:], now)
	le.PutUint16(s[0x36:], 0xffff) // no mount-count check
	le.PutUint16(s[0x38:], 0xEF53)
	le.PutUint16(s[0x3A:], 1) // clean
	le.PutUint16(s[0x3C:], 1) // continue on errors
	le.PutUint32(s[0x40:], now)
	le.PutUint32(s[0x4C:], 1) // dynamic revision
	le.PutUint32(s[0x54:], firstIno)
	le.PutUint16(s[0x58:], inodeSize)
	le.PutUint32(s[0x60:], incompatFiletype)
	le.PutUint32(s[0x64:], roSparseSuper|roLargeFile)
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return err
	}
	copy(s[0x68:], id[:])
	copy(s[0x78:], opt.Label)
	if _, err := rand.Read(s[0xEC : 0xEC+16]); err != nil { // hash seed
		return err
	}
	s[0xFC] = 1 // half_md4
	le.PutUint32(s[0x108:], now)

	gdt := make([]byte, l.gdtBlocks*blockSize)
	for g, d := range gds {
		o := g * gdSize
		le.PutUint32(gdt[o+0:], d.bbm)
		le.PutUint32(gdt[o+4:], d.ibm)
		le.PutUint32(gdt[o+8:], d.itab)
		le.PutUint16(gdt[o+12:], d.freeB)
		le.PutUint16(gdt[o+14:], d.freeI)
		le.PutUint16(gdt[o+16:], d.dirs16)
	}
	for g := uint32(0); g < l.groups; g++ {
		if !hasBackup(g) {
			continue
		}
		start := g * blocksPerGroup
		blk := make([]byte, blockSize)
		if g == 0 {
			copy(blk, sb)
		} else {
			// A backup superblock is a whole block whose first bytes are the
			// superblock, with its own group number.
			copy(blk, sb[1024:])
			le.PutUint16(blk[0x5A:], uint16(g))
		}
		if err := w(start, blk); err != nil {
			return err
		}
		if err := w(start+1, gdt); err != nil {
			return err
		}
	}
	return nil
}

type dirent struct {
	ino  uint32
	typ  uint8
	name string
}

// dirBlock lays out directory entries; the last one takes the rest of the block.
func dirBlock(es []dirent) []byte {
	b := make([]byte, blockSize)
	off := 0
	for i, e := range es {
		recLen := 8 + (len(e.name)+3)&^3
		if i == len(es)-1 {
			recLen = blockSize - off
		}
		le.PutUint32(b[off:], e.ino)
		le.PutUint16(b[off+4:], uint16(recLen))
		b[off+6] = uint8(len(e.name))
		b[off+7] = e.typ
		copy(b[off+8:], e.name)
		off += recLen
	}
	return b
}
