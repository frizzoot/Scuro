package cli

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"scuro/internal/term"
)

// commandAliases are words people type for a command that Scuro names
// differently. They only choose a hint: Scuro never runs them.
var commandAliases = map[string]string{
	"ls":     "ps",
	"list":   "ps",
	"vm":     "ps",
	"vms":    "ps",
	"images": "image",
	"users":  "user",
	"delete": "rm",
	"remove": "rm",
	"launch": "start",
	"run":    "create",
	"kill":   "stop",
}

// operandGroups are commands with actions that also take a VM in place of an
// action (`scuro forward web 8080`), so an unknown first word is not an
// error there.
var operandGroups = map[string]bool{"forward": true}

// innerActions are actions that Scuro runs itself, on this host or on a paired
// one, or that the completion scripts run. They are not in the command table,
// so help and completion leave them out.
var innerActions = map[string][]string{
	"peer":       {"bridge", "pair-bridge", "_store"},
	"completion": {"candidates"},
}

// actionsOf lists the actions of a top-level command, in table order. A
// command without actions gives none.
func actionsOf(group string) []string {
	var out []string
	for _, c := range commandTable {
		name, ok := strings.CutPrefix(c.path, group+" ")
		if ok && !strings.Contains(name, " ") && !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

// topCommands lists the commands `scuro help` shows, without plumbing.
func topCommands() []string {
	var out []string
	for _, c := range commandTable {
		if !strings.Contains(c.path, " ") && c.section != "" && c.section != "Plumbing" {
			out = append(out, c.path)
		}
	}
	return out
}

// unknownAction reports an action word that a command does not have
// (`scuro policy shwo`), in the same form as an unknown command. ok is false
// when args do not start with a command and an unknown action.
func unknownAction(args []string, stderr io.Writer) (rc int, ok bool) {
	if len(args) < 2 || strings.HasPrefix(args[1], "-") || operandGroups[args[0]] {
		return 0, false
	}
	actions := actionsOf(args[0])
	if len(actions) == 0 || slices.Contains(actions, args[1]) || slices.Contains(innerActions[args[0]], args[1]) {
		return 0, false
	}
	hint := "List the actions: scuro help " + args[0]
	if near := nearest(args[1], actions, nil); near != "" {
		hint = "Closest action: scuro " + args[0] + " " + near
	}
	term.UIErr(stderr, fmt.Sprintf("unknown %s action %q", args[0], args[1]), hint)
	return 2, true
}

// unknownCommand reports a word that is not a command, with the closest
// command as the hint when there is one.
func unknownCommand(word string, stderr io.Writer) int {
	hint := "List the commands: scuro help"
	if near := nearest(word, topCommands(), commandAliases); near != "" {
		hint = "Closest command: scuro " + near
	}
	term.UIErr(stderr, fmt.Sprintf("unknown command %q", word), hint)
	return 2
}

// nearest finds the one word in words that typed most likely meant: an
// alias, a word it starts, or a word at most two edits away. Several words
// equally near give none, so a hint never guesses.
func nearest(typed string, words []string, aliases map[string]string) string {
	typed = strings.ToLower(typed)
	if a, ok := aliases[typed]; ok {
		return a
	}
	best, bestDist, ties := "", 3, 0
	for _, w := range words {
		d := editDistance(typed, w)
		if len(typed) >= 3 && strings.HasPrefix(w, typed) {
			d = 1
		}
		switch {
		case d < bestDist:
			best, bestDist, ties = w, d, 0
		case d == bestDist:
			ties++
		}
	}
	if ties > 0 || len(typed) < 2 {
		return ""
	}
	return best
}

// editDistance counts the single-letter inserts, removals, changes and swaps
// of two neighbours that turn a into b.
func editDistance(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	d := make([][]int, len(ra)+1)
	for i := range d {
		d[i] = make([]int, len(rb)+1)
		d[i][0] = i
	}
	for j := range rb {
		d[0][j+1] = j + 1
	}
	for i := 1; i <= len(ra); i++ {
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			d[i][j] = min(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost)
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				d[i][j] = min(d[i][j], d[i-2][j-2]+1)
			}
		}
	}
	return d[len(ra)][len(rb)]
}
