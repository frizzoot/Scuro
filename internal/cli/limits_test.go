package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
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
