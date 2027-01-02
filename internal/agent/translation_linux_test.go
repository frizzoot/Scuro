package agent

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"scuro/internal/proto"
	"scuro/internal/translation"
)

func TestReadTranslation(t *testing.T) {
	dir := t.TempDir()
	marker, program := filepath.Join(dir, "translation.json"), filepath.Join(dir, "qemu-aarch64")
	if f, err := readTranslation(marker, program); f != nil || err != nil {
		t.Fatalf("an image without translation: %+v, %v", f, err)
	}
	write := func(path, data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// A static x86-64 program without anything in its table but one segment.
	elf := "\x7fELF\x02\x01\x01" + strings.Repeat("\x00", 9) + "\x02\x00\x3e\x00" + strings.Repeat("\x00", 12) + "\x40" + strings.Repeat("\x00", 21) +
		"\x38\x00\x01\x00" + strings.Repeat("\x00", 6) + "\x01" + strings.Repeat("\x00", 55)
	good, err := translation.Marker("arm64", io.NewSectionReader(strings.NewReader(elf), 0, int64(len(elf))))
	if err != nil {
		t.Fatal(err)
	}
	write(marker, string(good))
	if _, err := readTranslation(marker, program); err == nil || !strings.Contains(err.Error(), "no translator for its arm64 programs") {
		t.Errorf("no translator: %v", err)
	}
	write(program, elf)
	if f, err := readTranslation(marker, program); err != nil || f.Programs != "arm64" {
		t.Errorf("%+v, %v", f, err)
	}
	write(program, elf+"x")
	if _, err := readTranslation(marker, program); err == nil || err.Error() != fmt.Sprintf("the translator %s does not match the signed image", program) {
		t.Errorf("another translator: %v", err)
	}
	for _, bad := range []string{"", "{}", strings.Repeat(" ", translation.MaxSize+1), strings.Replace(string(good), "arm64", "riscv64", 1)} {
		write(marker, bad)
		if f, err := readTranslation(marker, program); err == nil {
			t.Errorf("accepted %.40q: %+v", bad, f)
		}
	}
}

func TestTranslationEnv(t *testing.T) {
	translationEnv = []string{translation.Env}
	defer func() { translationEnv = nil }()
	s, err := buildExecSpec(&execContext{dir: "/scratch"}, &proto.ExecRequest{Kind: proto.ExecRun, Argv: []string{"/bin/true"}, Env: []string{"QEMU_CPU=max"}})
	if err != nil {
		t.Fatal(err)
	}
	if first, last := slices.Index(s.env, translation.Env), slices.Index(s.env, "QEMU_CPU=max"); first < 0 || last < first {
		t.Errorf("a person can choose another processor: %q", s.env)
	}
}
