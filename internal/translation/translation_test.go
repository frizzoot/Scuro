package translation

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"strings"
	"testing"
)

// program is the start of an ELF program with one entry of this type in its table.
func program(machine, kind, entry uint16) []byte {
	b := make([]byte, 64+56+100)
	copy(b, "\x7fELF\x02\x01\x01")
	le := binary.LittleEndian
	le.PutUint16(b[16:], kind)
	le.PutUint16(b[18:], machine)
	le.PutUint64(b[32:], 64)
	le.PutUint16(b[54:], 56)
	le.PutUint16(b[56:], 1)
	le.PutUint32(b[64:], uint32(entry))
	return b
}

func TestMarker(t *testing.T) {
	good := program(62, 3, 1)
	data, err := Marker("arm64", io.NewSectionReader(bytes.NewReader(good), 0, int64(len(good))))
	if err != nil {
		t.Fatal(err)
	}
	f, err := Parse(data)
	if err != nil || f.Programs != "arm64" || f.Interpreter != "/usr/bin/qemu-aarch64" || len(f.SHA256) != 64 {
		t.Fatalf("%+v, %v", f, err)
	}
	if again, err := Digest(bytes.NewReader(good), int64(len(good))); err != nil || again != f.SHA256 {
		t.Errorf("another digest: %s, %v", again, err)
	}
	if _, err := Marker("riscv64", io.NewSectionReader(bytes.NewReader(good), 0, int64(len(good)))); err == nil {
		t.Error("accepted unknown programs")
	}
	change := func(edit func([]byte)) []byte { b := bytes.Clone(good); edit(b); return b }
	for want, b := range map[string][]byte{
		"not an x86-64 program":  program(183, 3, 1),
		"needs shared libraries": program(62, 3, 3),
		"header is not valid":    change(func(b []byte) { b[56] = 200 }),
		"EOF":                    change(func(b []byte) { b[33] = 200 }),
	} {
		if _, err := Digest(bytes.NewReader(b), int64(len(b))); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
	for _, b := range [][]byte{nil, good[:20], []byte("#!/bin/sh\n" + strings.Repeat(" ", 100)), program(62, 1, 1)} {
		if _, err := Digest(bytes.NewReader(b), int64(len(b))); err == nil {
			t.Errorf("accepted %.20q", b)
		}
	}
	if _, err := Digest(bytes.NewReader(good), maxInterpreter+1); err == nil {
		t.Error("accepted a very large translator")
	}
}

// The header of a real program, read as the one of the translator is.
func TestStaticOfThisProgram(t *testing.T) {
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Skip(err)
	}
	defer f.Close()
	if err := checkStatic(f); err != nil && !strings.Contains(err.Error(), "shared libraries") && !strings.Contains(err.Error(), "not an x86-64") {
		t.Error(err)
	}
}

func TestParseRefuses(t *testing.T) {
	const good = `{"version":1,"programs":"arm64","interpreter":"/usr/bin/qemu-aarch64","sha256":"HASH"}`
	hash := strings.Repeat("ab", 32)
	if _, err := Parse([]byte(strings.Replace(good, "HASH", hash, 1))); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string][2]string{
		"another version":    {`"version":1`, `"version":2`},
		"no version":         {`"version":1,`, ``},
		"another processor":  {"arm64", "riscv64"},
		"another translator": {"/usr/bin/qemu-aarch64", "/tmp/x"},
		"bad digest":         {"HASH", "abc"},
		"another field":      {`"version":1`, `"version":1,"flags":"C"`},
	} {
		text := strings.Replace(strings.Replace(good, change[0], change[1], 1), "HASH", hash, 1)
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("%s: accepted %s", name, text)
		}
	}
	if _, err := Parse(bytes.Repeat([]byte(" "), MaxSize+1)); err == nil {
		t.Error("accepted a very large file")
	}
}

func TestSupports(t *testing.T) {
	for pair, want := range map[[2]string]bool{{"amd64", "arm64"}: true, {"amd64", "amd64"}: false, {"amd64", "riscv64"}: false, {"arm64", "amd64"}: false, {"arm64", "arm64"}: false} {
		if Supports(pair[0], pair[1]) != want {
			t.Errorf("%v: want %v", pair, want)
		}
	}
}
