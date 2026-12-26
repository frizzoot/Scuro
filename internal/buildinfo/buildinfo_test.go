package buildinfo

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func sample() Identity {
	return Identity{Version: "v0.1.0-alpha.1", Revision: strings.Repeat("a", 40), SourceState: "clean", GoVersion: "go1.24.7", GOOS: "linux", GOARCH: "amd64", SHA256: "sha256:" + strings.Repeat("a", 64)}
}

func TestIdentityValidation(t *testing.T) {
	good := sample()
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Identity){
		func(i *Identity) { i.Version = "v1.0.0\x1b[31m" },
		func(i *Identity) { i.Revision = "not-a-commit" },
		func(i *Identity) { i.SourceState = "trusted" },
		func(i *Identity) { i.GoVersion = "go1.24\nsecret" },
		func(i *Identity) { i.GOOS = strings.Repeat("x", 40) },
		func(i *Identity) { i.SHA256 = "sha256:abcd" },
	} {
		i := good
		mutate(&i)
		if i.Validate() == nil {
			t.Fatalf("accepted invalid identity: %+v", i)
		}
		if i.String() != Unknown {
			t.Fatal("rendered malformed identity")
		}
	}
	a, b := good, good
	if same, known := SameSource(a, b); !same || !known {
		t.Fatal("same source not recognized")
	}
	b.SourceState = "modified"
	if _, known := SameSource(a, b); known {
		t.Fatal("modified checkout claimed an exact source identity")
	}
}

func TestCurrentPinsRunningInode(t *testing.T) {
	if os.Getenv("SCURO_BUILDINFO_CHILD") == "1" {
		fmt.Println("ready")
		bufio.NewReader(os.Stdin).ReadString('\n')
		json.NewEncoder(os.Stdout).Encode(Current())
		os.Exit(0)
	}
	if runtime.GOOS != "linux" {
		t.Skip("Linux running-inode semantics")
	}
	dir := t.TempDir()
	old := filepath.Join(dir, "program")
	data, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, data, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(old, "-test.run=^TestCurrentPinsRunningInode$")
	cmd.Env = append(os.Environ(), "SCURO_BUILDINFO_CHILD=1")
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	r := bufio.NewReader(out)
	if line, err := r.ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatalf("child not ready: %q %v", line, err)
	}
	replacement := filepath.Join(dir, "replacement")
	os.WriteFile(replacement, []byte("different installed file"), 0o755)
	if err := os.Rename(replacement, old); err != nil {
		t.Fatal(err)
	}
	io.WriteString(in, "continue\n")
	in.Close()
	var got Identity
	if err := json.NewDecoder(r).Decode(&got); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if got.SHA256 != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatalf("reported replacement instead of running inode: %+v", got)
	}
}
