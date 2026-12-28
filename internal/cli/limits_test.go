package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"scuro/internal/limits"
)

func TestLimitsChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "limits.json")
	var out, errb bytes.Buffer
	run := func(want int, verb string, args ...string) {
		t.Helper()
		out.Reset()
		errb.Reset()
		if rc := limitsChange(verb, args, path, &out, &errb); rc != want {
			t.Fatalf("%s %v: exit %d, want %d: %s", verb, args, rc, want, errb.String())
		}
	}
	is := func(want limits.Limits) {
		t.Helper()
		if l, err := limits.Load(path, false); err != nil || l != want {
			t.Fatalf("%+v, %v", l, err)
		}
	}
	run(0, "set", "-vcpus", "8")
	is(limits.Limits{VCPUs: 8})
	if !strings.Contains(out.String(), "no limit") {
		t.Fatalf("%s", out.String())
	}
	run(0, "set", "-memory-mib", "16384")
	is(limits.Limits{VCPUs: 8, MemoryMiB: 16384})
	run(0, "set", "-vcpus", "0")
	is(limits.Limits{MemoryMiB: 16384})
	for _, bad := range [][]string{nil, {"-vcpus", "-1"}, {"-vcpus", "x"}, {"-memory-mib", "9999999999"}, {"-vcpus", "2", "extra"}} {
		run(2, "set", bad...)
	}
	is(limits.Limits{MemoryMiB: 16384})
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("%v, %v", st.Mode(), err)
	}
	// A damaged file is replaced only by a full set of values.
	if err := os.WriteFile(path, []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	run(1, "set", "-vcpus", "4")
	run(0, "set", "-vcpus", "4", "-memory-mib", "0")
	is(limits.Limits{VCPUs: 4})
	run(0, "clear")
	run(0, "clear")
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

// Changes at the same time end as if one had come after the other.
func TestLimitsChangesDoNotUndoEachOther(t *testing.T) {
	path := filepath.Join(t.TempDir(), "limits.json")
	both := func(a, b []string) limits.Limits {
		t.Helper()
		if err := writeLimits(path, limits.Limits{VCPUs: 1, MemoryMiB: 1024}); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for _, args := range [][]string{a, b} {
			wg.Go(func() {
				var out, errb bytes.Buffer
				if rc := limitsChange(args[0], args[1:], path, &out, &errb); rc != 0 {
					t.Errorf("%v: exit %d: %s", args, rc, errb.String())
				}
			})
		}
		wg.Wait()
		l, err := limits.Load(path, false)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	for range 100 {
		if l := both([]string{"set", "-vcpus", "4"}, []string{"set", "-memory-mib", "2048"}); l != (limits.Limits{VCPUs: 4, MemoryMiB: 2048}) {
			t.Fatalf("a change was lost: %+v", l)
		}
		if l := both([]string{"clear"}, []string{"set", "-vcpus", "4"}); l != (limits.Limits{}) && l != (limits.Limits{VCPUs: 4}) {
			t.Fatalf("the cleared memory limit came back: %+v", l)
		}
	}
}
