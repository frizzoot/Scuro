package agent

import (
	"regexp"
	"strings"
)

// sessionEnvName is the variable with the settings for sshd's SetEnv. The first
// program of the Debian machine gives them to sshd (images/debian/workload.json),
// because a login session does not get the environment of sshd.
const sessionEnvName = "SCURO_SESSION_ENV"

var (
	placeholder = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=scuro-[0-9a-f]{32}$`)
	plainEnv    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=[A-Za-z0-9_./:,@%+=-]*$`)
)

// sessionEnv joins the variables of a login session in one line, or returns "" when
// secrets has no placeholder. Then the settings in the machine's own files are
// enough. sshd uses only its first SetEnv line, so base has to be in it too.
//
// A verify rule gives the machine a real value, also in secrets. It is left out:
// it is for the service that checks it, not for each program of a session.
func sessionEnv(base, secrets []string) string {
	var held []string
	for _, e := range secrets {
		if placeholder.MatchString(e) {
			held = append(held, e)
		}
	}
	if len(held) == 0 {
		return ""
	}
	var out []string
	for _, e := range base {
		if plainEnv.MatchString(e) {
			out = append(out, e)
		}
	}
	return strings.Join(append(out, held...), " ")
}
