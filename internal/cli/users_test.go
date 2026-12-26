package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestUsersAddRemoveAndList(t *testing.T) {
	old, oldEuid := usersFile, usersEuid
	usersFile = filepath.Join(t.TempDir(), "scuro", "users")
	t.Cleanup(func() { usersFile, usersEuid = old, oldEuid })
	run := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		rc := usersCmd(args, &out, &errb)
		return rc, out.String(), errb.String()
	}

	usersEuid = func() int { return 1000 }
	if rc, _, e := run("add", "1000"); rc != 1 || !strings.Contains(e, "sudo scuro user add 1000") {
		t.Fatalf("a normal user changed the list: %d %s", rc, e)
	}
	if rc, _, _ := run(); rc != 2 {
		t.Fatalf("bare users: rc %d", rc)
	}
	if rc, out, _ := run("ls"); rc != 0 || !strings.Contains(out, "Only root can run scuro") {
		t.Fatalf("empty list: %d %q", rc, out)
	}

	usersEuid = func() int { return 0 }
	if rc, out, e := run("add", "4242", "4243"); rc != 0 || !strings.Contains(out, "Allowed to run scuro: 4242, 4243") {
		t.Fatalf("add: %d %s %s", rc, out, e)
	}
	if rc, out, _ := run("add", "4242"); rc != 0 || !strings.Contains(out, "Already allowed: 4242") {
		t.Fatalf("add again: %d %s", rc, out)
	}
	st, err := os.Stat(usersFile)
	if err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("file mode: %v %v", st, err)
	}
	if rc, _, e := run("add", "no-such-user-here"); rc != 1 || !strings.Contains(e, "no-such-user-here") {
		t.Fatalf("unknown name: %d %s", rc, e)
	}
	if rc, out, _ := run("rm", "4243"); rc != 0 || !strings.Contains(out, "No longer allowed to run scuro: 4243") {
		t.Fatalf("rm: %d %s", rc, out)
	}
	if rc, out, _ := run("ls", "-json"); rc != 0 || !strings.Contains(out, `"uid": 4242`) || strings.Contains(out, "4243") {
		t.Fatalf("json: %d %s", rc, out)
	}
	if rc, out, _ := run("ls"); rc != 0 || !strings.Contains(out, "4242") || !strings.HasPrefix(out, "USER") {
		t.Fatalf("list: %d %s", rc, out)
	}
	if rc, _, _ := run("bogus"); rc != 2 {
		t.Fatal("bad usage accepted")
	}
}

func TestUsersInitPreservesRevocationAndRejectsInvalidUID(t *testing.T) {
	old, oldEuid := usersFile, usersEuid
	usersFile = filepath.Join(t.TempDir(), "users")
	usersEuid = func() int { return 0 }
	t.Cleanup(func() { usersFile, usersEuid = old, oldEuid })
	if rc := usersCmd([]string{"init", "0"}, io.Discard, io.Discard); rc != 0 {
		t.Fatalf("root-only init returned %d", rc)
	}
	if _, err := os.Stat(usersFile); err != nil {
		t.Fatal("root-only init did not record an authoritative empty list", err)
	}
	// Use a fresh file to model a separate installation with an old allowlist.
	usersFile = filepath.Join(t.TempDir(), "users")
	for _, args := range [][]string{{"init", "4242", "4243"}, {"rm", "4242"}, {"init", "4242", "4243"}} {
		var stderr bytes.Buffer
		if rc := usersCmd(args, io.Discard, &stderr); rc != 0 {
			t.Fatalf("users %v returned %d: %s", args, rc, &stderr)
		}
	}
	before, err := os.ReadFile(usersFile)
	if err != nil || strings.Contains(string(before), "4242") || !strings.Contains(string(before), "4243") {
		t.Fatalf("init changed the preserved list: %s %v", before, err)
	}
	if rc := usersCmd([]string{"add", "4294967295"}, io.Discard, io.Discard); rc == 0 {
		t.Fatal("accepted the reserved UID")
	}
	after, err := os.ReadFile(usersFile)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("invalid edit changed the allowlist: %s %v", after, err)
	}
}

func TestConcurrentUsersEdits(t *testing.T) {
	old, oldEuid := usersFile, usersEuid
	usersFile = filepath.Join(t.TempDir(), "users")
	usersEuid = func() int { return 0 }
	t.Cleanup(func() { usersFile, usersEuid = old, oldEuid })
	const edits = 24
	start := make(chan struct{})
	results := make(chan int, edits)
	var wg sync.WaitGroup
	for i := range edits {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			results <- usersCmd([]string{"add", strconv.Itoa(100000 + i)}, io.Discard, io.Discard)
		}()
	}
	close(start)
	wg.Wait()
	close(results)
	for result := range results {
		if result != 0 {
			t.Errorf("add returned %d", result)
		}
	}
	if uids, err := readUsers(); err != nil || len(uids) != edits {
		t.Fatalf("saved %d of %d edits: %v", len(uids), edits, err)
	}
}

// The installer seeds the access list with `scuro user init UID`. The action
// check that runs before any command must know the word, or every fresh
// install stops at the access list.
func TestInstallerUserInitIsAnAction(t *testing.T) {
	var stderr bytes.Buffer
	if rc, ok := unknownAction([]string{"user", "init", "1000"}, &stderr); ok {
		t.Fatalf("user init refused as unknown (rc %d): %s", rc, stderr.String())
	}
	script, err := os.ReadFile(filepath.Join("..", "..", "packaging", "host-setup.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), `user init "$2"`) {
		t.Fatal("host-setup.sh no longer seeds the list with user init. Update this test")
	}
}
