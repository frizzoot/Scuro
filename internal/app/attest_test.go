package app

import (
	"errors"
	"strings"
	"testing"

	"scuro/internal/agent"
	"scuro/internal/tpm"
)

func TestMatchImage(t *testing.T) {
	root, kern := strings.Repeat("ab", 32), strings.Repeat("cd", 32)
	cmdline := `console=ttyS0 dm-mod.create="root,,,ro,0 20480 verity 1 /dev/vda /dev/vda 4096 4096 2560 2561 sha256 ` + root + ` 00ff" root=/dev/dm-0 scuro.tpm=on scuro.kernel_sha256=` + kern
	ev := []tpm.Event{{Name: agent.EventCmdline, Value: cmdline}, {Name: agent.EventStart, Value: "/bin/x"}}
	if p := MatchImage(ev, root, kern); len(p) != 0 {
		t.Errorf("genuine boot flagged: %v", p)
	}
	if p := MatchImage(ev, strings.Repeat("00", 32), kern); len(p) != 1 {
		t.Errorf("other root hash not caught: %v", p)
	}
	if p := MatchImage(ev, root, strings.Repeat("00", 32)); len(p) != 1 {
		t.Errorf("other kernel not caught: %v", p)
	}
	if p := CheckEventOrder(ev); p != nil {
		t.Errorf("order: %v", p)
	}
	if p := CheckEventOrder(append(ev, tpm.Event{Name: "late"})); len(p) != 1 {
		t.Error("an entry after workload-start must be reported")
	}
	if p := CheckEventOrder(ev[:1]); len(p) != 1 {
		t.Error("a log without workload-start must be reported")
	}
}

func TestImageProblemsFailClosed(t *testing.T) {
	ok := func(string) (string, string, error) { return "aa", "bb", nil }
	if p := ImageProblems(nil, "", ok); len(p) == 0 {
		t.Error("unknown image: comparison skipped without a problem")
	}
	bad := func(string) (string, string, error) { return "", "", errors.New("signature does not verify") }
	if p := ImageProblems(nil, "base", bad); len(p) == 0 {
		t.Error("unverifiable image: comparison skipped without a problem")
	}
	// A comparison that can be made but finds nothing measured is a problem too.
	if p := ImageProblems(nil, "base", ok); len(p) == 0 {
		t.Error("empty measurements matched an image")
	}
}
