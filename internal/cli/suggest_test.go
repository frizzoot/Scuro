package cli

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

func TestUnknownCommandNamesTheClosest(t *testing.T) {
	for typed, want := range map[string]string{
		"stat":    "Closest command: scuro start",
		"images":  "Closest command: scuro image",
		"ls":      "Closest command: scuro ps",
		"vualt":   "Closest command: scuro vault",
		"zzzzzzz": "List the commands: scuro help",
	} {
		var out, errb bytes.Buffer
		if rc := run([]string{typed}, &out, &errb); rc != 2 {
			t.Errorf("%s: status %d", typed, rc)
		}
		if !strings.Contains(errb.String(), `Unknown command "`+typed+`"`) || !strings.Contains(errb.String(), want) {
			t.Errorf("%s: %q", typed, errb.String())
		}
	}
}

func TestUnknownActionIsAnError(t *testing.T) {
	for args, want := range map[string]string{
		"policy shwo":  "Closest action: scuro policy show",
		"vault list":   "Closest action: scuro vault ls",
		"image qqqqqq": "List the actions: scuro help image",
	} {
		var out, errb bytes.Buffer
		a := strings.Fields(args)
		if rc := run(a, &out, &errb); rc != 2 || out.Len() != 0 {
			t.Errorf("%s: status %d, stdout %q", args, rc, out.String())
		}
		if !strings.Contains(errb.String(), "Error: Unknown "+a[0]+" action") || !strings.Contains(errb.String(), want) {
			t.Errorf("%s: %q", args, errb.String())
		}
	}
	// A VM in place of an action is not an action.
	var out, errb bytes.Buffer
	run([]string{"forward", "web"}, &out, &errb)
	if strings.Contains(errb.String(), "Unknown forward action") {
		t.Errorf("forward VM taken for an action: %q", errb.String())
	}
}

func TestNearestNeverGuesses(t *testing.T) {
	if got := nearest("rm", []string{"rm", "ls"}, nil); got != "rm" {
		t.Errorf("exact word: %q", got)
	}
	if got := nearest("xs", []string{"ls", "ps"}, nil); got != "" {
		t.Errorf("tie gave %q", got)
	}
}

// Pairing, every peer link and the completion scripts run actions that the
// command table leaves out. The check for unknown actions must know them, or
// no host can pair and Tab completes nothing.
func TestInnerActionsReachTheirCommand(t *testing.T) {
	forced := strings.Split(authorizedLine("KEY"), `"`)[1]
	for _, command := range []string{forced, "scuro peer pair-bridge", "scuro peer _store", "scuro completion candidates -- peer"} {
		var stderr bytes.Buffer
		if rc, ok := unknownAction(strings.Fields(command)[1:], &stderr); ok {
			t.Errorf("%q refused as unknown (rc %d): %s", command, rc, stderr.String())
		}
	}
	for group, inner := range innerActions {
		for _, a := range actionsOf(group) {
			if slices.Contains(inner, a) {
				t.Errorf("help lists the inner action %s %s", group, a)
			}
		}
	}
}
