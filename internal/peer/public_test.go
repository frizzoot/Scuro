package peer

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestPairingPublicIdentityHasIndependentOwnership(t *testing.T) {
	id, dir := newID(t)
	if err := PublishIdentity(dir, id.Public); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, PublicIdentityFile)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != hex.EncodeToString(id.Public)+"\n" {
		t.Fatalf("wrong published key: %q", b)
	}
	key, err := ReadIdentity(dir)
	if os.Geteuid() != 0 {
		if err == nil || !strings.Contains(err.Error(), "root-owned") {
			t.Fatal("pairing accepted a non-root identity", err)
		}
		return
	}
	if err != nil || !key.Equal(id.Public) {
		t.Fatal("root identity not readable", err)
	}
}

func TestPairingIdentityRefusesSymlinkOrWritableFile(t *testing.T) {
	for _, kind := range []string{"link", "writable", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			id, dir := newID(t)
			path := filepath.Join(dir, PublicIdentityFile)
			switch kind {
			case "link":
				target := filepath.Join(t.TempDir(), "public")
				os.WriteFile(target, []byte(strings.Repeat("a", 64)+"\n"), 0o644)
				os.Symlink(target, path)
			case "writable":
				if err := PublishIdentity(dir, id.Public); err != nil {
					t.Fatal(err)
				}
				os.Chmod(path, 0o666)
			case "fifo":
				if err := syscall.Mkfifo(path, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := ReadIdentity(dir); err == nil {
				t.Fatal("unsafe public identity accepted")
			}
		})
	}
}

func TestPublicIdentityParsingIsExact(t *testing.T) {
	id, _ := newID(t)
	good := []byte(hex.EncodeToString(id.Public) + "\n")
	got, err := parsePublicIdentity(good)
	if err != nil || !got.Equal(id.Public) {
		t.Fatal("published public key lost", err)
	}
	for _, bad := range [][]byte{nil, good[:64], append(append([]byte(nil), good...), '}'), []byte(strings.Repeat("z", 64) + "\n"), []byte(strings.Repeat("a", 1<<20))} {
		if _, err := parsePublicIdentity(bad); err == nil {
			t.Fatal("malformed identity accepted")
		}
	}
}
