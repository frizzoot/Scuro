package guestinstall

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"os"
	"strings"
	"testing"
)

const mib = 1 << 20

// gptDisk builds a disk of size bytes with a GPT that lists the given
// [first, last] LBA pairs, for a sector size of ss.
func gptDisk(size, ss int64, ranges [][2]uint64) []byte {
	d := make([]byte, size)
	le := binary.LittleEndian
	ents := make([]byte, 128*128)
	for i, r := range ranges {
		e := ents[i*128 : (i+1)*128]
		copy(e, bytes.Repeat([]byte{0xaf}, 16))
		le.PutUint64(e[32:], r[0])
		le.PutUint64(e[40:], r[1])
	}
	h := d[ss : ss+92]
	copy(h, "EFI PART")
	le.PutUint32(h[8:], 0x10000)
	le.PutUint32(h[12:], 92)
	le.PutUint64(h[72:], 2)
	le.PutUint32(h[80:], 128)
	le.PutUint32(h[84:], 128)
	le.PutUint32(h[88:], crc32.ChecksumIEEE(ents))
	copy(d[2*ss:], ents)
	le.PutUint32(h[16:], crc32.ChecksumIEEE(h))
	return d
}

func mbrDisk(size int64, entries [4][3]uint32) []byte {
	d := make([]byte, size)
	for i, e := range entries {
		p := d[446+16*i:]
		p[4] = byte(e[0])
		binary.LittleEndian.PutUint32(p[8:], e[1])
		binary.LittleEndian.PutUint32(p[12:], e[2])
	}
	d[510], d[511] = 0x55, 0xaa
	return d
}

func TestReadPartitionsGPT(t *testing.T) {
	d := gptDisk(64*mib, 512, [][2]uint64{{2048, 4095}, {4096, 100000}})
	parts, err := ReadPartitions(bytes.NewReader(d), int64(len(d)))
	if err != nil {
		t.Fatal(err)
	}
	want := []Partition{{1, 2048 * 512, 2048 * 512}, {2, 4096 * 512, (100000 - 4096 + 1) * 512}}
	if len(parts) != 2 || parts[0] != want[0] || parts[1] != want[1] {
		t.Fatalf("got %+v want %+v", parts, want)
	}
}

func TestReadPartitionsGPT4096(t *testing.T) {
	d := gptDisk(64*mib, 4096, [][2]uint64{{64, 127}})
	parts, err := ReadPartitions(bytes.NewReader(d), int64(len(d)))
	if err != nil || len(parts) != 1 || parts[0].Offset != 64*4096 || parts[0].Size != 64*4096 {
		t.Fatalf("got %+v, %v", parts, err)
	}
}

func TestReadPartitionsRejectsDamagedGPT(t *testing.T) {
	good := gptDisk(64*mib, 512, [][2]uint64{{2048, 4095}})
	cases := map[string]func(d []byte){
		"header checksum":  func(d []byte) { d[512+40] ^= 1 },
		"entries checksum": func(d []byte) { d[1024+33] ^= 1 },
		"outside the disk": func(d []byte) {
			binary.LittleEndian.PutUint64(d[1024+40:], 1<<40)
			binary.LittleEndian.PutUint32(d[512+88:], crc32.ChecksumIEEE(d[1024:1024+128*128]))
			binary.LittleEndian.PutUint32(d[512+16:], 0)
			binary.LittleEndian.PutUint32(d[512+16:], crc32.ChecksumIEEE(d[512:512+92]))
		},
		"too many entries": func(d []byte) {
			binary.LittleEndian.PutUint32(d[512+80:], 1<<30)
			binary.LittleEndian.PutUint32(d[512+16:], 0)
			binary.LittleEndian.PutUint32(d[512+16:], crc32.ChecksumIEEE(d[512:512+92]))
		},
	}
	for name, damage := range cases {
		d := bytes.Clone(good)
		damage(d)
		if parts, err := ReadPartitions(bytes.NewReader(d), int64(len(d))); err == nil || !strings.Contains(err.Error(), "damaged") {
			t.Errorf("%s: accepted %+v, %v", name, parts, err)
		}
	}
}

func TestReadPartitionsMBR(t *testing.T) {
	d := mbrDisk(64*mib, [4][3]uint32{{0x83, 2048, 4096}, {0x82, 8192, 2048}, {0xee, 1, 100}})
	parts, err := ReadPartitions(bytes.NewReader(d), int64(len(d)))
	if err != nil || len(parts) != 2 || parts[0].Offset != 2048*512 || parts[1].Number != 2 {
		t.Fatalf("got %+v, %v", parts, err)
	}
	d = mbrDisk(1*mib, [4][3]uint32{{0x83, 2048, 4096}})
	if _, err := ReadPartitions(bytes.NewReader(d), int64(len(d))); err == nil {
		t.Fatal("a partition past the end of the file was accepted")
	}
}

func TestReadPartitionsExtended(t *testing.T) {
	d := mbrDisk(64*mib, [4][3]uint32{{0x83, 2048, 4096}, {0x05, 10000, 40000}})
	ebr := func(lba int64, typ byte, start, n uint32, nextTyp byte, next uint32) {
		s := d[lba*512:]
		s[446+4] = typ
		binary.LittleEndian.PutUint32(s[446+8:], start)
		binary.LittleEndian.PutUint32(s[446+12:], n)
		s[462+4] = nextTyp
		binary.LittleEndian.PutUint32(s[462+8:], next)
		s[510], s[511] = 0x55, 0xaa
	}
	ebr(10000, 0x83, 63, 1000, 0x05, 5000)
	ebr(15000, 0x83, 63, 2000, 0, 0)
	parts, err := ReadPartitions(bytes.NewReader(d), int64(len(d)))
	if err != nil || len(parts) != 3 {
		t.Fatalf("got %+v, %v", parts, err)
	}
	if parts[1].Offset != (10000+63)*512 || parts[2].Offset != (15000+63)*512 || parts[2].Size != 2000*512 {
		t.Fatalf("logical partitions: %+v", parts)
	}
	// A chain that points back at itself, and one that leaves the disk, must stop.
	ebr(15000, 0x83, 63, 2000, 0x05, 5000)
	if _, err := ReadPartitions(bytes.NewReader(d), int64(len(d))); err == nil {
		t.Fatal("a looping chain was accepted")
	}
	ebr(15000, 0x83, 63, 2000, 0x05, 0xffffffff)
	if _, err := ReadPartitions(bytes.NewReader(d), int64(len(d))); err == nil {
		t.Fatal("a chain that leaves the disk was accepted")
	}
}

func TestReadPartitionsNoTable(t *testing.T) {
	d := make([]byte, 4*mib)
	copy(d[1024+56:], []byte{0x53, 0xef}) // an ext superblock at the start, no table
	parts, err := ReadPartitions(bytes.NewReader(d), int64(len(d)))
	if err != nil || len(parts) != 1 || parts[0].Offset != 0 || parts[0].Size != 0 {
		t.Fatalf("got %+v, %v", parts, err)
	}
}

func TestEditDiskAttachesRangesWithoutPartscan(t *testing.T) {
	d := gptDisk(64*mib, 512, [][2]uint64{{2048, 4095}})
	path := t.TempDir() + "/disk.raw"
	if err := writeFile(path, d); err != nil {
		t.Fatal(err)
	}
	h := &fakeHost{}
	if err := editDisk(h.run, path, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if len(h.attached) != 1 || !strings.Contains(h.attached[0], "--offset 1048576 --sizelimit 1048576") {
		t.Fatalf("attached: %v", h.attached)
	}
}

func writeFile(path string, data []byte) error { return os.WriteFile(path, data, 0o600) }
