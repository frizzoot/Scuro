package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"scuro/internal/helperipc"
)

// The forms that the command guide promises work through command dispatch:
// an option after the name, spelled with one dash or two, and secret set with
// its options before or after the name.
func TestOptionOrderThroughDispatch(t *testing.T) {
	t.Setenv("HOME", t.TempDir()) // rm drops ssh pins kept there
	var mu sync.Mutex
	var reqs []helperipc.Request
	scriptedDaemon(t, func(req helperipc.Request) helperipc.Response {
		mu.Lock()
		reqs = append(reqs, req)
		mu.Unlock()
		return helperipc.Response{}
	})
	sent := func(op string) []string {
		mu.Lock()
		defer mu.Unlock()
		var names []string
		for _, r := range reqs {
			if r.Op == op {
				names = append(names, r.Name)
			}
		}
		reqs = nil
		return names
	}
	for _, args := range [][]string{
		{"rm", "web", "-y"}, {"rm", "web", "--y"}, {"rm", "--yes", "web"}, {"rm", "-yes", "web"},
	} {
		var out, errb bytes.Buffer
		if rc := run(args, &out, &errb); rc != 0 {
			t.Fatalf("%v: rc=%d %s", args, rc, &errb)
		}
		if got := sent(helperipc.OpRemove); !slices.Equal(got, []string{"web"}) {
			t.Fatalf("%v sent removals %q", args, got)
		}
	}

	value := filepath.Join(t.TempDir(), "value")
	if err := os.WriteFile(value, []byte("not-a-real-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"secret", "set", "tok", "-type", "api_key", "-file", value},
		{"secret", "set", "-type", "api_key", "-file", value, "tok"},
		{"secret", "set", "-type", "api_key", "tok", "-file", value},
		{"secret", "set", "--type=api_key", "--file", value, "tok"},
	} {
		var out, errb bytes.Buffer
		if rc := run(args, &out, &errb); rc != 0 {
			t.Fatalf("%v: rc=%d %s", args, rc, &errb)
		}
		if got := sent(helperipc.OpSecretSetTyped); !slices.Equal(got, []string{"tok"}) {
			t.Fatalf("%v stored %q", args, got)
		}
	}
	for _, args := range [][]string{
		{"secret", "set", "tok", "other", "-file", value},
		{"secret", "set", "-file", value},
	} {
		var out, errb bytes.Buffer
		if rc := run(args, &out, &errb); rc == 0 {
			t.Errorf("%v was accepted", args)
		}
	}
	if got := sent(helperipc.OpSecretSetTyped); len(got) != 0 {
		t.Fatalf("a refused form was sent: %q", got)
	}
}
