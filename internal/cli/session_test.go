package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSessionUsage(t *testing.T) {
	for _, args := range [][]string{{}, {"x"}, {"-json", "x"}, {"-json", "-pack", "a"}, {"-pack", "a", "-unpack", "b"}, {"-bytes", "1"}, {"-bytes", "0"}, {"-unpack", "a", "-bytes", "-1"}, {"-json", "-bytes", "1"}} {
		var out, errs bytes.Buffer
		if rc := sessionCmd(args, strings.NewReader(""), &out, &errs); rc != 2 || out.Len() != 0 || errs.Len() == 0 {
			t.Errorf("%q: %d %s%s", args, rc, &out, &errs)
		}
	}
}

func TestSessionTree(t *testing.T) {
	from, to := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(from, "a"), []byte("text"), 0o600); err != nil {
		t.Fatal(err)
	}
	var archive, out, errs bytes.Buffer
	if rc := sessionCmd([]string{"-pack", from}, nil, &archive, &errs); rc != 0 {
		t.Fatal(&errs)
	}
	// A size beyond every disk is refused before a file is made.
	if rc := sessionCmd([]string{"-unpack", to, "-bytes", "4611686018427387904"}, bytes.NewReader(archive.Bytes()), &out, &errs); rc != 1 || !strings.Contains(errs.String(), "has no space for a copy of") {
		t.Errorf("%d %s", rc, &errs)
	}
	if left, _ := os.ReadDir(to); len(left) != 0 {
		t.Error(left)
	}
	if rc := sessionCmd([]string{"-unpack", to}, bytes.NewReader(archive.Bytes()), &out, &errs); rc != 0 || out.Len() != 0 {
		t.Errorf("%d %s", rc, &errs)
	}
	if b, err := os.ReadFile(filepath.Join(to, "a")); err != nil || string(b) != "text" {
		t.Error(string(b), err)
	}
	// The files cannot be larger than the copy that was announced.
	errs.Reset()
	if rc := sessionCmd([]string{"-unpack", t.TempDir(), "-bytes", "4"}, bytes.NewReader(archive.Bytes()), &out, &errs); rc != 0 {
		t.Errorf("%d %s", rc, &errs)
	}
	small := t.TempDir()
	for _, size := range []string{"3", "0"} {
		errs.Reset()
		if rc := sessionCmd([]string{"-unpack", small, "-bytes", size}, bytes.NewReader(archive.Bytes()), &out, &errs); rc != 1 || !strings.Contains(errs.String(), "Error: The files are larger than the "+size+" B of this copy") {
			t.Errorf("%d %s", rc, &errs)
		}
	}
	if left, _ := os.ReadDir(small); len(left) != 0 {
		t.Error(left)
	}
	// Directories and empty files are a copy of 0 bytes.
	empty := t.TempDir()
	if err := errors.Join(os.Mkdir(filepath.Join(empty, "folder"), 0o700), os.WriteFile(filepath.Join(empty, "folder", "file"), nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	archive.Reset()
	errs.Reset()
	if rc := sessionCmd([]string{"-pack", empty}, nil, &archive, &errs); rc != 0 {
		t.Fatal(&errs)
	}
	if rc := sessionCmd([]string{"-unpack", small, "-bytes", "0"}, &archive, &out, &errs); rc != 0 {
		t.Errorf("%d %s", rc, &errs)
	}
	if info, err := os.Stat(filepath.Join(small, "folder", "file")); err != nil || info.Size() != 0 {
		t.Error(err)
	}
	errs.Reset()
	if rc := sessionCmd([]string{"-pack", filepath.Join(from, "none")}, nil, &out, &errs); rc != 1 || !strings.HasPrefix(errs.String(), "Error: ") {
		t.Errorf("%d %s", rc, &errs)
	}
}
