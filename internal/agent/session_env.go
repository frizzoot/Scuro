package agent

import (
	"os"
	"regexp"
	"slices"
	"strings"
)

// sessionEnvFile has the variables for the login sessions of a machine, in one line
// for sshd's SetEnv. The first program of the Debian machine reads it
// (images/debian/workload.json): a session does not get the environment of sshd.
// It is a file and not a variable, so a policy cannot give the machine another line.
const sessionEnvFile = "session-env"

// A placeholder as the router makes it. No other text goes into the line.
var placeholder = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=scuro-[0-9a-f]{32}$`)

// placeholderEnv returns the entries of env that the router names as placeholders.
// The value alone does not decide: a real one can look like a placeholder.
func placeholderEnv(env, names []string) []string {
	var out []string
	for _, e := range env {
		name, _, _ := strings.Cut(e, "=")
		if slices.Contains(names, name) && placeholder.MatchString(e) {
			out = append(out, e)
		}
	}
	return out
}

// writeSessionEnv writes the file, or removes it when there is no placeholder. Node
// has a variable of its own for the inspection CA, which those requests need.
func writeSessionEnv(path string, held, trust []string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	if len(held) == 0 {
		return nil
	}
	line := slices.Clone(held)
	for _, e := range trust {
		if strings.HasPrefix(e, "NODE_EXTRA_CA_CERTS=") {
			line = append(line, e)
		}
	}
	return os.WriteFile(path, []byte(strings.Join(line, " ")+"\n"), 0o600)
}
