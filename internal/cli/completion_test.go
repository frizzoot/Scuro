package cli

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

func TestCompletionContext(t *testing.T) {
	for _, tt := range []struct {
		name   string
		before []string
		prefix string
		kind   string
		words  []string
		files  bool
	}{
		{name: "root command", prefix: "kern", words: []string{"kernel"}},
		{name: "nested action", before: []string{"control", "network"}, words: []string{"block", "restore"}},
		{name: "nested flag", before: []string{"control", "network", "block"}, prefix: "-a", words: []string{"-all"}},
		{name: "wrong scope", before: []string{"control", "vms", "resume"}, prefix: "-json"},
		{name: "stopped VM", before: []string{"start"}, prefix: "wo", kind: "stopped", words: []string{"work"}},
		{name: "paused VM", before: []string{"resume"}, kind: "paused", words: []string{"other", "work"}},
		{name: "running VM", before: []string{"ssh", "-user", "agent"}, kind: "running", words: []string{"other", "work"}},
		{name: "SSH setup", before: []string{"ssh", "-setup"}},
		{name: "SSH forget", before: []string{"ssh", "-forget"}, prefix: "wo", kind: "vm", words: []string{"work"}},
		{name: "SSH command", before: []string{"ssh", "work"}, prefix: "-i"},
		{name: "exec command", before: []string{"exec", "-env", "KEY=value", "work", "--"}, prefix: "-t"},
		{name: "no names for a new VM", before: []string{"rename", "work"}},
		{name: "flag value", before: []string{"create", "-image"}, kind: "image", words: []string{"other", "work"}},
		{name: "inline flag value", before: []string{"create"}, prefix: "--image=wo", kind: "image", words: []string{"--image=work"}},
		{name: "clone destination", before: []string{"clone", "-project"}, prefix: "wo", kind: "project", words: []string{"work"}, files: true},
		{name: "member project", before: []string{"project", "add"}, prefix: "wo", kind: "project", words: []string{"work"}, files: true},
		{name: "member VM", before: []string{"project", "add", "work"}, kind: "vm", words: []string{"other", "work"}},
		{name: "new VM label", before: []string{"create", "-image=other"}},
		{name: "new hostname", before: []string{"create", "-hostname"}},
		{name: "file flag", before: []string{"image", "sign"}, prefix: "-key=/tmp/", files: true},
		{name: "kernel kind", before: []string{"kernel", "verify"}, prefix: "c", words: []string{"cpu"}},
		{name: "kernel bundle", before: []string{"kernel", "verify", "cpu"}, files: true},
		{name: "installed kernel", before: []string{"kernel", "verify", "-installed", "cpu"}},
		{name: "explicit false", before: []string{"kernel", "verify", "-installed=false", "cpu"}, files: true},
		{name: "GPU address", before: []string{"gpu", "reserve"}, kind: "gpu-address", words: []string{"other", "work"}},
		{name: "port for selected VM", before: []string{"forward", "work"}, kind: "port", words: []string{"other", "work"}},
		{name: "flag after port", before: []string{"forward", "work", "22"}, prefix: "-lis", words: []string{"-listen"}},
		{name: "flag after name", before: []string{"build", "debian"}, prefix: "-dr", words: []string{"-dry-run"}},
		{name: "policy list", before: []string{"mcp", "-policy"}, prefix: "base,wo", kind: "policy", words: []string{"base,work"}},
		{name: "policy or file", before: []string{"policy", "show"}, prefix: "wo", kind: "policy", words: []string{"work"}, files: true},
		{name: "apply VM then policy", before: []string{"policy", "apply", "work"}, prefix: "wo", kind: "policy", words: []string{"work"}, files: true},
		{name: "vault name", before: []string{"vault", "show"}, kind: "vault", words: []string{"other", "work"}},
		{name: "peer name", before: []string{"peer", "ping"}, kind: "peer-name", words: []string{"other", "work"}},
		{name: "secret flag", before: []string{"secret", "set", "existing", "-type"}, prefix: "l", words: []string{"login"}},
		{name: "copy VM path", before: []string{"cp", "local"}, prefix: "agent@wo", kind: "ssh-vm", words: []string{"agent@work:"}, files: true},
		{name: "copy remote path", before: []string{"cp"}, prefix: "work:/"},
		{name: "copy local destination", before: []string{"cp", "work:"}, prefix: "./", files: true},
		{name: "after option terminator", before: []string{"import", "--"}, prefix: "-disk", files: true},
		{name: "unknown flag", before: []string{"start", "-unknown"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var kinds []string
			got := completeScuro(tt.before, tt.prefix, func(kind string, state completionState) []string {
				kinds = append(kinds, kind)
				return []string{"work", "other", "work"}
			})
			if !reflect.DeepEqual(got.words, tt.words) || got.files != tt.files {
				t.Fatalf("got %+v, want words %v and files %v", got, tt.words, tt.files)
			}
			if tt.kind == "" && len(kinds) != 0 || tt.kind != "" && !reflect.DeepEqual(kinds, []string{tt.kind}) {
				t.Fatalf("unexpected resource lookup %v, want %q", kinds, tt.kind)
			}
		})
	}
}

func TestCompletionFiltersDaemonResources(t *testing.T) {
	resp := &helperipc.Response{
		VMs: []helperipc.VMInfo{
			{Name: "work", State: helperipc.StateRunning, HostPorts: []int{22, 8080}},
			{Name: "saved", State: helperipc.StateStopped},
			{Name: "frozen", State: helperipc.StatePaused},
			{Name: "imported", State: helperipc.StateRunning, NoAgent: true, Console: true},
			{Name: "bad\nname", State: helperipc.StateRunning},
		},
		Images: []helperipc.ImageInfo{
			{Name: "native"},
			{Name: "imported", Boot: "disk"},
		},
		Vaults: []helperipc.VaultInfo{
			{Name: "saved"},
			{Name: "work", InUse: true},
		},
	}
	state := completionState{positionals: []string{"work"}}
	for kind, want := range map[string][]string{
		"stopped": {"saved"}, "running": {"work", "imported"}, "paused": {"frozen"},
		"live": {"work", "frozen", "imported"}, "agent-vm": {"work"}, "console-vm": {"imported"},
		"ssh-vm": {"work"}, "port": {"22", "8080"}, "imported-image": {"imported"}, "idle-vault": {"saved"},
	} {
		if got := completionResponse(kind, state, resp); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %v, want %v", kind, got, want)
		}
	}
}

func TestCompletionBashHook(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is unavailable")
	}
	dir := t.TempDir()
	socket := filepath.Join(dir, "daemon.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	reply := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			reply <- err
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		var req helperipc.Request
		if err := proto.ReadMax(conn, daemon.TypeRequest, &req, helperipc.MaxFrame); err != nil {
			reply <- err
			return
		}
		if req.Op != helperipc.OpList {
			reply <- fmt.Errorf("completion requested %q instead of VM inventory", req.Op)
			return
		}
		resp := helperipc.Response{VMs: []helperipc.VMInfo{
			{Name: "debian", State: helperipc.StateRunning},
			{Name: "other", State: helperipc.StateRunning},
		}}
		reply <- proto.WriteMax(conn, daemon.TypeResponse, resp, helperipc.MaxFrame)
	}()

	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	wrapper := `#!/bin/sh
exec "$SCURO_COMPLETION_TEST_BINARY" -test.run='^TestCompletionFixtureCLI$' -- "$@"
`
	if err := os.WriteFile(filepath.Join(dir, "scuro"), []byte(wrapper), 0700); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "completion.bash")
	if err := os.WriteFile(script, []byte(bashCompletion), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bash, "--noprofile", "--norc", "-ec", `
		source "$1"
		complete -p scuro >/dev/null
		COMP_LINE='scuro kern'; COMP_CWORD=1; COMP_WORDS=(scuro kern)
		_scuro scuro kern scuro
		[[ "${COMPREPLY[*]}" == kernel ]]
		COMP_LINE='scuro ssh deb'; COMP_CWORD=2; COMP_WORDS=(scuro ssh deb)
		_scuro scuro deb ssh
		[[ "${COMPREPLY[*]}" == debian ]]
	`, "scuro-completion-test", script)
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "BASH_ENV=",
		"SCURO_COMPLETION_TEST_BINARY="+binary, "SCURO_COMPLETION_TEST_SOCKET="+socket)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("Bash completion failed: %v\n%s", err, out)
	}
	if err := <-reply; err != nil {
		t.Fatal(err)
	}
}

func TestCompletionFixtureCLI(t *testing.T) {
	socket := os.Getenv("SCURO_COMPLETION_TEST_SOCKET")
	if socket == "" {
		t.Skip("completion subprocess fixture")
	}
	app.DaemonSocket = socket
	for i, arg := range os.Args {
		if arg == "--" && i+1 < len(os.Args) && os.Args[i+1] == "completion" {
			os.Exit(completionScript(os.Args[i+2:], os.Stdout, os.Stderr))
		}
	}
	t.Fatal("fixture requires a completion command")
}
