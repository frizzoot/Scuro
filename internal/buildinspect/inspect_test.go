package buildinspect

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"scuro/internal/buildinfo"
	"strings"
	"testing"
)

func TestInspectStrippedBinaryWithoutExecutingIt(t *testing.T) {
	dir := t.TempDir()
	sentinel := filepath.Join(dir, "must-not-exist")
	src := filepath.Join(dir, "main.go")
	code := fmt.Sprintf("package main\nimport \"os\"\nfunc main(){ os.WriteFile(%q, []byte(\"executed\"), 0600) }\n", sentinel)
	if err := os.WriteFile(src, []byte(code), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "program")
	id := "scuro.v1:v0.1.0-alpha.1:" + strings.Repeat("a", 40) + ":clean:" + strings.Repeat("b", 64)
	// runtime.GOROOT is empty in a -trimpath test binary, so use the go on PATH.
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go command on PATH")
	}
	cmd := exec.Command(goBin, "build", "-trimpath", "-buildvcs=false", "-ldflags=-s -w -buildid="+id, "-o", path, src)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("fixture build: %v %s", err, out)
	}
	i, err := Inspect(path)
	if err != nil {
		t.Fatal(err)
	}
	want := buildinfo.Identity{Version: "v0.1.0-alpha.1", Revision: strings.Repeat("a", 40)}
	if i.Version != want.Version || i.Revision != want.Revision || i.SourceState != "clean" || i.Agent != strings.Repeat("b", 64) || i.GoVersion == "" || i.SHA256 == "" {
		t.Fatalf("lost stamped provenance: %+v", i)
	}
	data, _ := os.ReadFile(path)
	sum := sha256.Sum256(data)
	if i.SHA256 != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatal("wrong artifact hash")
	}
	if _, err := os.Stat(sentinel); !os.IsNotExist(err) {
		t.Fatal("inspection executed a program")
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Inspect(link); err == nil {
		t.Fatal("followed symlink")
	}
	if _, err := Inspect(dir); err == nil {
		t.Fatal("accepted directory")
	}
	plain := filepath.Join(dir, "not-go")
	os.WriteFile(plain, []byte("not an executable"), 0o755)
	if _, err := Inspect(plain); err == nil {
		t.Fatal("accepted non-Go bytes")
	}
}

func TestNoteAndStampBounds(t *testing.T) {
	note := make([]byte, 20)
	binary.LittleEndian.PutUint32(note[0:4], 4)
	binary.LittleEndian.PutUint32(note[4:8], 4)
	binary.LittleEndian.PutUint32(note[8:12], 4)
	copy(note[12:16], "Go\x00\x00")
	copy(note[16:], "test")
	if id, err := noteID(note, binary.LittleEndian); err != nil || id != "test" {
		t.Fatalf("%s %v", id, err)
	}
	for _, data := range [][]byte{nil, note[:15], bytes.Repeat([]byte{0}, 1025)} {
		if _, err := noteID(data, binary.LittleEndian); err == nil {
			t.Fatal("malformed note accepted")
		}
	}
	i := buildinfo.Current()
	for _, id := range []string{
		"other.v1:v1.0.0:unknown:clean:unknown",
		"scuro.v1:v1.0.0:bad:clean:unknown",
		"scuro.v1:v1.0.0:" + strings.Repeat("a", 40) + ":unsafe:unknown",
		"scuro.v1:v1.0.0:" + strings.Repeat("a", 40) + ":clean:bad",
		"scuro.v1:v1.0.0:" + strings.Repeat("a", 40) + ":clean",
	} {
		if _, err := buildinfo.ParseStamp(id, i); err == nil {
			t.Fatal("malformed provenance accepted")
		}
	}
}

func FuzzBuildNote(f *testing.F) {
	f.Add([]byte("invalid"))
	id := []byte("scuro.v1:v0.1.0-alpha.1:" + strings.Repeat("a", 40) + ":clean:" + strings.Repeat("b", 64))
	note := make([]byte, 16+len(id))
	binary.LittleEndian.PutUint32(note[:4], 4)
	binary.LittleEndian.PutUint32(note[4:8], uint32(len(id)))
	binary.LittleEndian.PutUint32(note[8:12], 4)
	copy(note[12:16], "Go\x00\x00")
	copy(note[16:], id)
	f.Add(note)
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 2048 {
			t.Skip()
		}
		for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
			if id, err := noteID(data, order); err == nil {
				if len(id) == 0 || len(id) > 1008 {
					t.Fatal("note escaped its bound")
				}
				i := buildinfo.Current()
				if parsed, err := buildinfo.ParseStamp(id, i); err == nil && (parsed.Validate() != nil || strings.ContainsAny(parsed.String(), "\r\n\x1b")) {
					t.Fatal("unvalidated identity rendered")
				}
			}
		}
	})
}
