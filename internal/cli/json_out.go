package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"scuro/internal/term"
)

// listSchemaVersion is the "schema_version" of the -json output of the list
// commands (ps, image ls, doctor, forward ls, firewall ls, vault ls, disk ls).
// Fields are only added within a version; a removed or changed field raises it.
const listSchemaVersion = 1

// jsonFlag takes -json or --json out of args, wherever it stands, so commands
// that match their arguments by position accept it too. -json=false switches it
// off, and the last one counts, as in package flag. What follows "--" is a
// name, never an option.
func jsonFlag(args []string) ([]string, bool) {
	var rest []string
	found := false
	for i, a := range args {
		if a == "--" {
			return append(rest, args[i:]...), found
		}
		name, value, given := strings.Cut(a, "=")
		if !given {
			value = "true"
		}
		on, err := strconv.ParseBool(value)
		if (name == "-json" || name == "--json") && err == nil {
			found = on
			continue
		}
		rest = append(rest, a)
	}
	return rest, found
}

// writeJSON prints {"schema_version": 1, key: list} for a list command. A nil
// list is written as [], so scripts can always iterate over it.
func writeJSON[T any](stdout, stderr io.Writer, key string, list []T) int {
	if list == nil {
		list = []T{}
	}
	return writeJSONObject(stdout, stderr, map[string]any{key: list})
}

// writeJSONObject prints fields as one object, with "schema_version" first.
func writeJSONObject(stdout, stderr io.Writer, fields map[string]any) int {
	b, err := json.MarshalIndent(fields, "", "  ")
	if err != nil {
		term.UIErr(stderr, "Cannot write the JSON output: "+term.ErrText(err))
		return 1
	}
	comma := ","
	if len(fields) == 0 {
		comma = "\n"
	}
	fmt.Fprintf(stdout, "{\n  \"schema_version\": %d%s%s\n", listSchemaVersion, comma, b[1:])
	return 0
}
