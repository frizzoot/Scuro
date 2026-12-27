package agent

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

const testPlaceholder = "TOK=scuro-0123456789abcdef0123456789abcdef"

func TestSessionEnv(t *testing.T) {
	base := slices.Concat(ProxyEnv, []string{"GIT_SSL_CAINFO=/run/scuro-ca/ca-bundle.pem", "BAD=a b", "BAD2=\"x"})
	for _, c := range []struct {
		name    string
		secrets []string
		want    string
	}{
		{"no secret", nil, ""},
		{"only a real value of a verify rule", []string{"KEY=real-value"}, ""},
		{"a real value stays out", []string{testPlaceholder, "KEY=real-value", "KEY2=scuro-real"},
			strings.Join(ProxyEnv, " ") + " GIT_SSL_CAINFO=/run/scuro-ca/ca-bundle.pem " + testPlaceholder},
	} {
		if got := sessionEnv(base, c.secrets); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
	for _, e := range ProxyEnv {
		if !plainEnv.MatchString(e) {
			t.Errorf("%s would be left out", e)
		}
	}
}

// The first program of the Debian machine gives the line to sshd as one argument,
// and starts sshd as before without it.
func TestDebianWorkloadSessionEnv(t *testing.T) {
	w, err := LoadWorkload("../../images/debian/workload.json")
	if err != nil {
		t.Fatal(err)
	}
	if w.Argv[0] != "/bin/sh" || len(w.Argv) != 3 {
		t.Fatalf("argv %q", w.Argv)
	}
	dir := t.TempDir()
	sshd := dir + "/sshd"
	if err := os.WriteFile(sshd, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := strings.NewReplacer("/run/sshd", dir+"/run", "/usr/sbin/sshd", sshd).Replace(w.Argv[2])
	for line, want := range map[string]string{
		"":                       "-D\n-e\n",
		"A=b " + testPlaceholder: "-D\n-e\n-o\nSetEnv=A=b " + testPlaceholder + "\n",
	} {
		cmd := exec.Command("/bin/sh", "-c", script)
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		if line != "" {
			cmd.Env = append(cmd.Env, sessionEnvName+"="+line)
		}
		out, err := cmd.CombinedOutput()
		if err != nil || string(out) != want {
			t.Errorf("%q: got %q, %v, want %q", line, out, err, want)
		}
	}
}
