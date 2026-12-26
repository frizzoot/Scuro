package cli

import (
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

var completionUsage = usageOf("completion")

func completionScript(args []string, stdout, stderr io.Writer) int {
	if len(args) >= 3 && args[0] == "candidates" && args[1] == "--" {
		result := completeScuro(args[2:len(args)-1], args[len(args)-1], completionResources)
		if result.files {
			fmt.Fprintln(stdout, "files")
		} else {
			fmt.Fprintln(stdout, "words")
		}
		for _, word := range result.words {
			fmt.Fprintln(stdout, word)
		}
		return 0
	}
	if len(args) == 1 {
		switch args[0] {
		case "bash":
			io.WriteString(stdout, bashCompletion)
			return 0
		case "zsh":
			io.WriteString(stdout, zshCompletion)
			return 0
		case "fish":
			io.WriteString(stdout, fishCompletion)
			return 0
		case "-h", "--help":
			fmt.Fprint(stdout, completionUsage)
			return 0
		}
	}
	fmt.Fprint(stderr, completionUsage)
	return 2
}

type completionResult struct {
	words []string
	files bool
}

type completionState struct {
	path        string
	spec        commandSpec
	options     map[string]string
	positionals []string
}

// completeScuro receives the arguments before the cursor and the current
// prefix, which may be empty. It never dispatches the command being typed.
func completeScuro(before []string, prefix string, lookup func(string, completionState) []string) completionResult {
	state := completionState{options: make(map[string]string)}
	for len(before) > 0 {
		child := strings.TrimSpace(state.path + " " + before[0])
		spec, ok := completionCmds[child]
		if !ok || strings.ContainsAny(before[0], " 	") {
			break
		}
		state.path, state.spec = child, spec
		before = before[1:]
	}
	if state.path == "" && len(before) > 0 {
		return completionResult{}
	}

	atSubcommand := len(before) == 0
	flags := map[string]string{"h": "", "help": ""}
	for _, entry := range strings.Fields(state.spec.flags) {
		name, kind, _ := strings.Cut(entry, "=")
		flags[name] = kind
	}
	optionsAllowed := true
	for len(before) > 0 {
		arg := before[0]
		before = before[1:]
		switch {
		case optionsAllowed && arg == "--":
			optionsAllowed = false
		case optionsAllowed && strings.HasPrefix(arg, "-") && arg != "-":
			name, value, inline := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-"), "=")
			kind, ok := flags[name]
			if !ok || name == "h" || name == "help" {
				return completionResult{}
			}
			if kind != "" && !inline {
				if len(before) == 0 {
					return completeValue(kind, prefix, state, lookup)
				}
				value, before = before[0], before[1:]
			}
			if kind == "" && !inline {
				value = "true"
			}
			state.options[name] = value
		default:
			state.positionals = append(state.positionals, arg)
			optionsAllowed = optionsAllowed && !state.spec.trailing
		}
	}

	if optionsAllowed && strings.HasPrefix(prefix, "-") {
		flag, value, inline := strings.Cut(prefix, "=")
		dashes := "-"
		if strings.HasPrefix(flag, "--") {
			dashes = "--"
		}
		name := strings.TrimPrefix(flag, dashes)
		if inline {
			result := completeValue(flags[name], value, state, lookup)
			for i, word := range result.words {
				result.words[i] = flag + "=" + word
			}
			return result
		}
		var result completionResult
		for name := range flags {
			result.add(dashes+name, prefix)
		}
		if prefix == "-" {
			result.words = append(result.words, "--help")
		}
		return result.sorted()
	}

	result := completeValue(state.positionalKind(), prefix, state, lookup)
	if atSubcommand {
		parent := state.path
		if parent != "" {
			parent += " "
		}
		for path := range completionCmds {
			if child, ok := strings.CutPrefix(path, parent); ok && child != "" && !strings.Contains(child, " ") {
				result.add(child, prefix)
			}
		}
	}
	return result.sorted()
}

func (s completionState) positionalKind() string {
	index := len(s.positionals)
	switch s.path {
	case "ssh":
		if s.enabled("config") || s.enabled("setup") {
			return ""
		}
		if index == 0 && (s.enabled("forget") || s.enabled("pinned")) {
			return "vm"
		}
	case "agent install", "agent remove":
		if _, hasRoot := s.options["root"]; hasRoot {
			return ""
		}
	case "kernel verify":
		if index == 1 && s.enabled("installed") {
			return ""
		}
	case "image sign":
		if s.enabled("all") {
			return ""
		}
	}
	return s.spec.argKind(index)
}

func (s completionState) enabled(flag string) bool {
	enabled, _ := strconv.ParseBool(s.options[flag])
	return enabled
}

func completeValue(kind, prefix string, state completionState, lookup func(string, completionState) []string) completionResult {
	var result completionResult
	for _, choice := range strings.Split(kind, "|") {
		switch choice {
		case "", "word":
		case "file":
			result.files = true
		case "local-source":
			result.files = !strings.Contains(prefix, ":")
		case "vm-path":
			if _, remote := vmPath(prefix); remote {
				continue
			}
			user, _, hasUser := strings.Cut(prefix, "@")
			result.files = true
			if strings.ContainsAny(prefix, "/:") {
				continue
			}
			for _, name := range lookup("ssh-vm", state) {
				if hasUser {
					name = user + "@" + name
				}
				if _, valid := vmPath(name + ":"); valid {
					result.add(name+":", prefix)
				}
			}
		case "vm-route":
			if !strings.Contains(prefix, ":") {
				for _, name := range lookup("vm", state) {
					result.add(name+":", prefix)
				}
			}
		case "policies":
			items := prefix[:strings.LastIndexByte(prefix, ',')+1]
			for _, name := range lookup("policy", state) {
				result.add(items+name, prefix)
			}
		case "project", "policy", "build-spec", "peer-name", "vm", "running", "paused", "live", "stopped", "agent-vm",
			"console-vm", "port", "forward-name", "forward-port", "image", "imported-image", "vault", "idle-vault", "idle-disk", "gpu-address", "secret", "volume":
			for _, word := range lookup(choice, state) {
				result.add(word, prefix)
			}
		default:
			result.add(choice, prefix)
		}
	}
	return result.sorted()
}

func (r *completionResult) add(word, prefix string) {
	if strings.HasPrefix(word, prefix) && !strings.ContainsAny(word, "\r\n\t\x1b") {
		r.words = append(r.words, word)
	}
}

func (r completionResult) sorted() completionResult {
	slices.Sort(r.words)
	r.words = slices.Compact(r.words)
	return r
}
