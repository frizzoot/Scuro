package agent

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"scuro/internal/proto"
	"scuro/internal/workload"
)

const (
	testToken = "TOK=scuro-0123456789abcdef0123456789abcdef"
	testLLM   = "LLM=scuro-fedcba9876543210fedcba9876543210"
	// The real value of a verify rule that looks like a placeholder.
	testOwn = "OWN=scuro-00000000000000000000000000000000"
)

func TestFetchSessionEnv(t *testing.T) {
	env := []string{testToken, testOwn, "KEY=real", testLLM}
	for _, c := range []struct {
		name  string
		older bool // the router of v0.1.0-alpha.1
		names []string
		want  []string
	}{
		{"placeholders only", false, []string{"TOK", "LLM"}, []string{testToken, testLLM}},
		{"a name with another value", false, []string{"KEY"}, nil},
		{"none", false, nil, nil},
		{"older router", true, []string{"TOK"}, nil},
	} {
		SessionEnv = []string{"OLD=1"}
		_, got, _, err := FetchInspectCA(func() (net.Conn, error) {
			a, b := net.Pipe()
			go func() {
				defer b.Close()
				var req proto.ConnectRequest
				if proto.Read(b, proto.TypeConnectRequest, &req) != nil || !req.CA {
					return
				}
				if c.older && req.NamePlaceholders {
					proto.Write(b, proto.TypeConnectReply, proto.ConnectReply{Code: proto.CodeBadRequest})
					return
				}
				rep := proto.CAReply{Code: proto.CodeOK, PEM: "PEM", Env: env}
				if req.NamePlaceholders {
					rep.Placeholders = c.names
				}
				proto.Write(b, proto.TypeCAReply, rep)
			}()
			return a, nil
		})
		if err != nil || !slices.Equal(got, env) {
			t.Fatalf("%s: %d variables for the workload, %v", c.name, len(got), err)
		}
		if !slices.Equal(SessionEnv, c.want) {
			t.Errorf("%s: %d variables for sessions, want %d", c.name, len(SessionEnv), len(c.want))
		}
	}
	SessionEnv = nil
}

// The first program of the Debian machine adds the file to the SetEnv that sshd already
// has, and starts sshd as before without the file.
func TestDebianWorkloadSessionEnv(t *testing.T) {
	w, err := workload.Load("../../images/debian/workload.json")
	if err != nil {
		t.Fatal(err)
	}
	if w.Argv[0] != "/bin/sh" || len(w.Argv) != 3 {
		t.Fatalf("argv %q", w.Argv)
	}
	dir := t.TempDir()
	sshd, file := filepath.Join(dir, "sshd"), filepath.Join(dir, sessionEnvFile)
	fake := `#!/bin/sh
if [ "$1" = -T ]; then
	[ ! -e "$0.broken" ] || exit 1
	printf '%s\n' 'port 22' 'setenv https_proxy=http://127.0.0.1:3128' 'setenv MINE=a "b" c\d' 'usepam yes'
	exit
fi
printf '<%s>' "$@"
`
	if err := os.WriteFile(sshd, []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(w.Argv[2], filepath.Join(TrustDir, sessionEnvFile)) {
		t.Fatalf("the workload does not read %s", sessionEnvFile)
	}
	script := strings.NewReplacer("/run/sshd", dir+"/run", "/usr/sbin/sshd", sshd, filepath.Join(TrustDir, sessionEnvFile), file).Replace(w.Argv[2])
	run := func() string {
		cmd := exec.Command("/bin/sh", "-c", script)
		// A policy can name a variable like this. It must not reach the command.
		cmd.Env = []string{"PATH=/usr/bin:/bin", "SCURO_SESSION_ENV=real", "f=real", "c=real"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Errorf("%v: %s", err, out)
		}
		return string(out)
	}
	check := func(what string, held, trust []string, want string) {
		t.Helper()
		if err := writeSessionEnv(file, held, trust); err != nil {
			t.Fatal(err)
		}
		if got := run(); got != want {
			t.Errorf("%s:\n got %s\nwant %s", what, got, want)
		}
	}
	node := "NODE_EXTRA_CA_CERTS=/run/scuro-ca/inspect-ca.pem"
	check("no secret", nil, []string{node}, "<-D><-e>")
	check("two secrets", []string{testToken, testLLM}, []string{"CURL_CA_BUNDLE=/x", node},
		`<-D><-e><-o><SetEnv=`+testToken+" "+testLLM+" "+node+` "https_proxy=http://127.0.0.1:3128" "MINE=a \"b\" c\\d" >`)
	if st, err := os.Stat(file); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("file: %v, %v", st, err)
	}
	if err := os.WriteFile(sshd+".broken", nil, 0o644); err != nil {
		t.Fatal(err)
	}
	check("sshd cannot show its settings", []string{testToken}, nil, "<-D><-e>")
	os.Remove(sshd + ".broken")
	check("the secrets are gone", nil, nil, "<-D><-e>")
}
