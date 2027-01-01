package cli

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// namesFile lists each name that scripts and AI agents can use: the commands
// with their options, and the MCP tools with their inputs. A script of an
// earlier version must still work, so a name leaves the list only on purpose.
//
// After a change that adds a name, write the file again:
//
//	go test ./internal/cli -run TestNamesStay -update
//
// To remove or rename one, delete its line by hand. docs/compatibility.md says
// when that is possible.
const namesFile = "testdata/names.txt"

// currentNames is what this version has, one name in each line.
func currentNames() []string {
	names := map[string]bool{}
	for _, c := range commandTable {
		if c.section == "Plumbing" || c.internal || strings.Contains(c.about, "(run by") || strings.HasPrefix(c.path, "completion ") {
			continue // for Scuro itself
		}
		names["scuro "+c.path] = true
		for _, f := range strings.Fields(c.flags) {
			name, _, _ := strings.Cut(f, "=")
			names["scuro "+c.path+" -"+name] = true
		}
	}
	for _, t := range mcpTools {
		kind := "changes something"
		if t.readOnly {
			kind = "only reads"
		}
		names["mcp "+t.name+" ("+kind+")"] = true
		props, _ := t.schema["properties"].(map[string]any)
		for p := range props {
			names["mcp "+t.name+" "+p] = true
		}
	}
	return slices.Sorted(maps.Keys(names))
}

func TestNamesStay(t *testing.T) {
	path := filepath.Join(testDir, namesFile)
	data, err := os.ReadFile(path)
	if err != nil && !(os.IsNotExist(err) && *updateExamples) {
		t.Fatal(err)
	}
	now := currentNames()
	listed := strings.FieldsFunc(string(data), func(r rune) bool { return r == '\n' })
	for _, name := range listed {
		if !slices.Contains(now, name) {
			t.Errorf("%q is gone. A script or an AI agent can use it. See docs/compatibility.md", name)
		}
	}
	if t.Failed() {
		return
	}
	if *updateExamples {
		if err := os.WriteFile(path, []byte(strings.Join(now, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	for _, name := range now {
		if !slices.Contains(listed, name) {
			t.Errorf("%q is new. Add it: go test ./internal/cli -run TestNamesStay -update", name)
		}
	}
	if !slices.Equal(listed, now) {
		t.Errorf("%s is not sorted", namesFile)
	}
}

// The list takes the options from the command table, so the table must have
// each option that the usage names.
func TestTableHasTheOptionsOfTheUsage(t *testing.T) {
	quoted := regexp.MustCompile(`'[^']*'`) // the options of another program
	option := regexp.MustCompile(`(?:^|[\s\[|])-([a-z][a-z0-9-]*)`)
	for _, c := range commandTable {
		if slices.ContainsFunc(commandTable, func(o commandSpec) bool { return strings.HasPrefix(o.path, c.path+" ") }) {
			continue // its actions have the options
		}
		has := map[string]bool{}
		for _, f := range strings.Fields(c.flags) {
			name, _, _ := strings.Cut(f, "=")
			has[name] = true
		}
		for _, m := range option.FindAllStringSubmatch(quoted.ReplaceAllString(c.usage, ""), -1) {
			if !has[m[1]] {
				t.Errorf("the flags of %s lack -%s", c.path, m[1])
			}
		}
	}
}
