package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
	"scuro/internal/textsafe"
)

// mcpClient sends its lines, and closes the connection when it has the answers that
// it waits for. The server gives a client that left only a short time.
type mcpClient struct {
	io.Reader
	mu      sync.Mutex
	out     bytes.Buffer
	missing int
	done    chan struct{}
}

func (c *mcpClient) Read(b []byte) (int, error) {
	n, err := c.Reader.Read(b)
	if err == io.EOF {
		select {
		case <-c.done:
		case <-time.After(time.Minute):
		}
	}
	return n, err
}

func (c *mcpClient) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.missing--; c.missing == 0 {
		close(c.done)
	}
	return c.out.Write(b)
}

// mcpTalk sends lines to a server and returns the answers by id.
func mcpTalk(t *testing.T, s *mcpServer, lines ...string) map[string]map[string]any {
	t.Helper()
	return mcpTalkFor(t, s, 0, lines...)
}

// mcpTalkFor is mcpTalk for a client that waits for this many answers.
func mcpTalkFor(t *testing.T, s *mcpServer, answers int, lines ...string) map[string]map[string]any {
	t.Helper()
	c := &mcpClient{Reader: strings.NewReader(strings.Join(lines, "\n") + "\n"), missing: answers, done: make(chan struct{})}
	if answers == 0 {
		close(c.done)
	}
	if err := s.serve(c, c); err != nil {
		t.Fatal(err)
	}
	out := &c.out
	res := map[string]map[string]any{}
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("bad line %q: %v", l, err)
		}
		b, _ := json.Marshal(m["id"])
		res[string(b)] = m
	}
	return res
}

func toolNames(t *testing.T, s *mcpServer) map[string]bool {
	t.Helper()
	r := mcpTalk(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	names := map[string]bool{}
	tools := r["1"]["result"].(map[string]any)["tools"].([]any)
	for _, x := range tools {
		names[x.(map[string]any)["name"].(string)] = true
	}
	return names
}

type fakeRun struct {
	calls [][]string
	stdin []string
	out   map[string]string
	rc    map[string]int
}

func (f *fakeRun) run(_ context.Context, args []string, in io.Reader, expected string) (string, string, int) {
	f.calls = append(f.calls, args)
	if in != nil {
		b, _ := io.ReadAll(in)
		f.stdin = append(f.stdin, string(b))
	}
	key := args[0]
	if rc := f.rc[key]; rc != 0 {
		return "", "Error: failed " + key, rc
	}
	if key == "create" && f.out[key] == "" {
		name := args[len(args)-1]
		return `{"name":"` + name + `","vm":{"name":"` + name + `","instance":"instance-` + name + `"}}`, "", 0
	}
	if o, ok := f.out[key]; ok {
		return o, "", 0
	}
	return `{"schema_version":1}`, "", 0
}

func newTestServer(allowRun bool, policies string, anyVM bool, dir string, f *fakeRun) *mcpServer {
	s := newMCPServer(allowRun, policies, anyVM, dir, io.Discard)
	s.run = f.run
	s.policyName = func(name string) (string, error) { return name, nil }
	s.waitExec = func(string, string, time.Duration) error { return nil }
	return s
}

func TestMCPHandshakeBothGenerations(t *testing.T) {
	s := newTestServer(false, "", false, "", &fakeRun{})
	r := mcpTalk(t, s,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"server/discover"}`,
		`{"jsonrpc":"2.0","id":3,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":4,"method":"nope"}`,
		`not json`)
	if v := r["1"]["result"].(map[string]any)["protocolVersion"]; v != "2024-11-05" {
		t.Errorf("an older client was not given its own version: %v", v)
	}
	if v := r["2"]["result"].(map[string]any)["supportedVersions"]; v == nil {
		t.Error("no discover answer")
	}
	if r["3"]["result"] == nil {
		t.Error("ping unanswered")
	}
	if e := r["4"]["error"].(map[string]any); e["code"] != float64(-32601) {
		t.Errorf("unknown method: %v", e)
	}
	if e := r["null"]["error"].(map[string]any); e["code"] != float64(-32700) {
		t.Errorf("parse error: %v", e)
	}
	if len(r) != 5 {
		t.Errorf("notifications must not be answered: %d answers", len(r))
	}
	if v := negotiateVersion("1999-01-01"); v != mcpProtocolVersions[0] {
		t.Errorf("unknown version answered with %s", v)
	}
}

func TestMCPToolSetFollowsFlags(t *testing.T) {
	ro := toolNames(t, newTestServer(false, "", false, "", &fakeRun{}))
	for _, n := range []string{"scuro_list_vms", "scuro_vm_info", "scuro_policy_check", "scuro_peers", "scuro_kernels"} {
		if !ro[n] {
			t.Errorf("read-only mode lacks %s", n)
		}
	}
	for _, n := range []string{"scuro_start", "scuro_exec", "scuro_stop", "scuro_remove", "scuro_copy_in", "scuro_copy_out"} {
		if ro[n] {
			t.Errorf("read-only mode offers %s", n)
		}
	}
	run := toolNames(t, newTestServer(true, "", false, "", &fakeRun{}))
	if !run["scuro_exec"] || !run["scuro_start"] || run["scuro_copy_in"] {
		t.Errorf("-allow-run without -dir: %v", run)
	}
	full := toolNames(t, newTestServer(true, "", false, t.TempDir(), &fakeRun{}))
	if !full["scuro_copy_in"] || !full["scuro_copy_out"] {
		t.Errorf("-dir does not turn copying on: %v", full)
	}
	// Nothing sensitive is ever offered, whatever the flags.
	for n := range full {
		for _, bad := range []string{"secret", "firewall_allow", "pair", "build", "sign", "key", "daemon", "policy_apply"} {
			if strings.Contains(n, bad) {
				t.Errorf("tool %s looks sensitive", n)
			}
		}
	}
}

func call(t *testing.T, s *mcpServer, tool, args string) (string, bool) {
	t.Helper()
	r := mcpTalkFor(t, s, 1, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+tool+`","arguments":`+args+`}}`)
	if e, ok := r["1"]["error"]; ok {
		return e.(map[string]any)["message"].(string), true
	}
	raw, err := json.Marshal(r["1"]["result"])
	var res struct {
		Content []struct{ Text string }
		IsError bool
	}
	if err != nil || json.Unmarshal(raw, &res) != nil || len(res.Content) == 0 {
		t.Fatalf("no result of %s %s: %v", tool, args, r)
	}
	return res.Content[0].Text, res.IsError
}

func TestMCPReadOnlyToolsRunScuroJSON(t *testing.T) {
	f := &fakeRun{out: map[string]string{"ps": `{"vms":[]}`}}
	s := newTestServer(false, "", false, "", f)
	if text, isErr := call(t, s, "scuro_list_vms", `{}`); isErr || text != `{"vms":[]}` {
		t.Fatalf("%q %v", text, isErr)
	}
	if got := strings.Join(f.calls[0], " "); got != "ps -a -json" {
		t.Errorf("ran %q", got)
	}
	if _, isErr := call(t, s, "scuro_kernels", `{}`); isErr {
		t.Fatal("kernel ls failed in read-only mode")
	}
	if got := strings.Join(f.calls[1], " "); got != "kernel ls -json" {
		t.Errorf("ran %q", got)
	}

	if _, isErr := call(t, s, "scuro_vm_info", `{"name":"bad name"}`); !isErr {
		t.Error("a bad VM name was accepted")
	}
	f.rc = map[string]int{"info": 1}
	if text, isErr := call(t, s, "scuro_vm_info", `{"name":"box"}`); !isErr || !strings.Contains(text, "failed info") {
		t.Errorf("a failure was not reported: %q %v", text, isErr)
	}
	if _, isErr := call(t, s, "scuro_exec", `{"name":"box","command":["ls"]}`); !isErr {
		t.Error("exec answered in read-only mode")
	}
}

func TestMCPRunToolsOnlyActOnVMsItStarted(t *testing.T) {
	f := &fakeRun{out: map[string]string{"create": `{"schema_version":1,"name":"job","vm":{"name":"job","instance":"instance-job"}}`, "exec": `{"exit_code":0}`}}
	s := newTestServer(true, "", false, "", f)
	if text, isErr := call(t, s, "scuro_exec", `{"name":"job","command":["ls"]}`); !isErr || !strings.Contains(text, "not started by this server") {
		t.Fatalf("exec on an unstarted VM: %q %v", text, isErr)
	}
	if _, isErr := call(t, s, "scuro_start", `{"policy":"job"}`); isErr {
		t.Fatal("start failed")
	}
	f.calls = nil
	if text, isErr := call(t, s, "scuro_exec", `{"name":"job","command":["echo","hi"],"stdin":"in","timeout_seconds":30,"dir":"/scratch"}`); isErr {
		t.Fatalf("exec: %q", text)
	}
	if got := strings.Join(f.calls[0], " "); got != "exec -json -t 30 -dir /scratch @job -- echo hi" {
		t.Errorf("ran %q", got)
	}
	if f.stdin[len(f.stdin)-1] != "in" {
		t.Errorf("stdin %q", f.stdin)
	}
	if _, isErr := call(t, s, "scuro_remove", `{"name":"job"}`); isErr {
		t.Fatal("remove failed")
	}
	if _, isErr := call(t, s, "scuro_exec", `{"name":"job","command":["ls"]}`); !isErr {
		t.Error("a removed VM is still allowed")
	}
	// -any-vm lifts the restriction.
	s2 := newTestServer(true, "", true, "", &fakeRun{})
	if text, isErr := call(t, s2, "scuro_exec", `{"name":"other","command":["ls"]}`); isErr {
		t.Errorf("-any-vm: %q", text)
	}
}

func TestMCPStartOnlyNamedPolicies(t *testing.T) {
	f := &fakeRun{}
	s := newTestServer(true, "workbench, other", false, "", f)
	if _, isErr := call(t, s, "scuro_start", `{"policy":"evil"}`); !isErr || len(f.calls) != 0 {
		t.Error("an unlisted policy was started")
	}
	if _, isErr := call(t, s, "scuro_start", `{"policy":"workbench","image":"workbench"}`); isErr {
		t.Fatal("a listed policy was refused")
	}
	if got := strings.Join(f.calls[0], " "); got != "create -json -start -from workbench -hostname workbench -image workbench workbench" {
		t.Errorf("ran %q", got)
	}
	if _, isErr := call(t, s, "scuro_start", `{"policy":"../x"}`); !isErr {
		t.Error("a path was accepted as a policy name")
	}
}

// The start tool makes a new VM with exactly the policy's name: a policy
// named differently inside is refused, not renamed, and a taken hostname is
// an error that says so, never a VM under a suffixed name.
func TestMCPStartIsNewOnlyUnderTheExactName(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SCURO_POLICY_PATH", dir)
	pol := `{"version":1,"name":"NAME","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},"network":{}}`
	os.WriteFile(filepath.Join(dir, "job.json"), []byte(strings.Replace(pol, "NAME", "job", 1)), 0o600)
	os.WriteFile(filepath.Join(dir, "odd.json"), []byte(strings.Replace(pol, "NAME", "other", 1)), 0o600)
	f := &fakeRun{rc: map[string]int{}}
	s := newTestServer(true, "", false, "", f)
	s.policyName = savedPolicyName
	if text, isErr := call(t, s, "scuro_start", `{"policy":"odd"}`); !isErr || !strings.Contains(text, "named other inside") || len(f.calls) != 0 {
		t.Fatalf("a renamed policy: %q %v %v", text, isErr, f.calls)
	}
	if text, isErr := call(t, s, "scuro_start", `{"policy":"missing"}`); !isErr || len(f.calls) != 0 {
		t.Fatalf("a missing policy: %q %v", text, isErr)
	}
	f.rc["create"] = 1
	if text, isErr := call(t, s, "scuro_start", `{"policy":"job"}`); !isErr || !strings.Contains(text, "failed create") {
		t.Fatalf("a taken hostname: %q %v", text, isErr)
	}
	// A reply about another VM is not recorded as this session's.
	f.rc["create"] = 0
	f.out = map[string]string{"create": `{"name":"job-2","vm":{"name":"job-2","instance":"i"}}`}
	if _, isErr := call(t, s, "scuro_start", `{"policy":"job"}`); !isErr {
		t.Fatal("a VM under another hostname was accepted")
	}
	if len(s.started) != 0 {
		t.Fatalf("recorded %v", s.started)
	}
}

func TestMCPCopyStaysInsideTheExchangeFolder(t *testing.T) {
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	outside := t.TempDir()
	os.WriteFile(filepath.Join(dir, "in.txt"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(outside, "secret"), []byte("s"), 0o644)
	os.Symlink(outside, filepath.Join(dir, "link"))
	f := &fakeRun{out: map[string]string{"create": `{"name":"job","vm":{"name":"job","instance":"instance-job"}}`}}
	s := newTestServer(true, "", false, dir, f)
	var in, out [][2]string
	s.copyIn = func(_ context.Context, name, local, remote, expected string) error {
		in = append(in, [2]string{local, remote})
		return nil
	}
	s.copyOut = func(_ context.Context, name, remote, localDir, expected string) error {
		out = append(out, [2]string{remote, localDir})
		return nil
	}
	call(t, s, "scuro_start", `{"policy":"job"}`)

	if text, isErr := call(t, s, "scuro_copy_in", `{"name":"job","source":"in.txt","dest":"/scratch/"}`); isErr {
		t.Fatalf("copy in: %q", text)
	}
	if len(in) != 1 || in[0][0] != filepath.Join(dir, "in.txt") {
		t.Errorf("copied %v", in)
	}
	for _, src := range []string{"../" + filepath.Base(outside) + "/secret", outside + "/secret", "link/secret", "/etc/passwd"} {
		args, _ := json.Marshal(map[string]string{"name": "job", "source": src, "dest": "/scratch/"})
		if _, isErr := call(t, s, "scuro_copy_in", string(args)); !isErr {
			t.Errorf("source %q was accepted", src)
		}
	}
	if text, isErr := call(t, s, "scuro_copy_out", `{"name":"job","source":"/scratch/r.txt"}`); isErr {
		t.Fatalf("copy out: %q", text)
	}
	if len(out) != 1 || out[0][1] != filepath.Join(dir, "job") {
		t.Errorf("results went to %v", out)
	}
}

func TestMCPCleansOutput(t *testing.T) {
	if got, _ := toolText("ok\x1b[31mred\x1b[0m\x07\ttab\nline"); got != "ok[31mred[0m\ttab\nline" {
		t.Errorf("%q", got)
	}
	long, _ := toolText(strings.Repeat("é", mcpMaxText))
	if !strings.HasSuffix(long, "é\n[truncated]") || len(long) > mcpMaxText+20 || !utf8.ValidString(long) {
		t.Errorf("not bounded: %d", len(long))
	}
	// A control or hidden character in JSON is escaped, or stands in a string:
	// both are gone after the client decodes it, and the rest is as it was.
	doc := "{\n  \"schema_version\": 1, \"a\\u001b[2Jb\": [\"x\\u202ey\", \"tag\U000E0041\", \"q\\\"\\\\\", 1.50, null]\n}"
	got, tooLong := toolText(doc)
	if want := "{\n  \"schema_version\": 1, \"a[2Jb\": [\"xy\", \"tag\", \"q\\\"\\\\\", 1.50, null]\n}"; got != want || tooLong {
		t.Errorf("got %q, want %q", got, want)
	}
	if text, tooLong := toolText(`["` + strings.Repeat("a", mcpMaxText) + `"]`); !tooLong || strings.HasPrefix(text, "[") {
		t.Errorf("JSON that is too long gave %.80q", text)
	}
}

// The reply of scuro_exec stays valid JSON, whatever the command prints.
func TestMCPExecReplyIsWholeAndBounded(t *testing.T) {
	for name, c := range map[string]struct {
		stdout, stderr string
		cut            bool
	}{
		"short":        {"out\ttab\n", "err", false},
		"long":         {strings.Repeat("line\n", 1<<20/5), "err", true},
		"both long":    {strings.Repeat("a", 1<<20), strings.Repeat("b", 1<<20), true},
		"escaped":      {strings.Repeat("\"<\\", 1<<18), "", true},
		"wide":         {strings.Repeat("日本語", 1<<17), "é", true},
		"hidden":       {"a\x1b]0;x\x07b\U000E0041\u202Ec", "", false},
		"only control": {strings.Repeat("\x1b", 1<<20), "", false},
	} {
		reply, _ := json.Marshal(map[string]any{"schema_version": 1, "name": "job", "exit_code": 3, "timed_out": true, "stdout": c.stdout, "stderr": c.stderr, "truncated": false})
		s := newTestServer(true, "", true, "", &fakeRun{out: map[string]string{"exec": string(reply)}})
		text, isErr := call(t, s, "scuro_exec", `{"name":"job","command":["x"]}`)
		var got execJSON
		if err := json.Unmarshal([]byte(text), &got); err != nil || isErr || len(text) > mcpMaxText {
			t.Errorf("%s: %d bytes, error %v %v", name, len(text), isErr, err)
			continue
		}
		if got.Name != "job" || got.ExitCode != 3 || !got.TimedOut || got.Truncated != c.cut {
			t.Errorf("%s: lost a field: %+v", name, execJSON{Name: got.Name, ExitCode: got.ExitCode, TimedOut: got.TimedOut, Truncated: got.Truncated})
		}
		if !strings.HasPrefix(textsafe.Strip(c.stdout), got.Stdout) || !strings.HasPrefix(c.stderr, got.Stderr) {
			t.Errorf("%s: changed the output", name)
		}
		if c.cut && len(text) < mcpMaxText*9/10 {
			t.Errorf("%s: cut to %d bytes of %d", name, len(text), mcpMaxText)
		}
	}
}

func TestMCPFailureAlwaysHasAText(t *testing.T) {
	s := newTestServer(true, "", true, "", &fakeRun{})
	stdout := ""
	s.run = func(context.Context, []string, io.Reader, string) (string, string, int) { return stdout, "\n", 1 }
	if text, isErr := call(t, s, "scuro_exec", `{"name":"job","command":["x"]}`); !isErr || text != "scuro exec failed (exit status 1)" {
		t.Errorf("%q %v", text, isErr)
	}
	stdout = "only here"
	if text, isErr := call(t, s, "scuro_exec", `{"name":"job","command":["x"]}`); !isErr || text != "only here" {
		t.Errorf("%q %v", text, isErr)
	}
}

func TestMCPRefusesWrongArguments(t *testing.T) {
	f := &fakeRun{}
	s := newTestServer(true, "", true, t.TempDir(), f)
	for _, c := range []struct{ tool, args, want string }{
		{"scuro_list_vms", `{"all":true}`, "unknown argument all"},
		{"scuro_exec", `{"name":"job","command":["x"],"cwd":"/x"}`, "unknown argument cwd"},
		{"scuro_exec", `{"name":7,"command":["x"]}`, "name must be a string"},
		{"scuro_exec", `{"name":"job","command":"ls -l"}`, "command must be a list of strings"},
		{"scuro_exec", `{"name":"job","command":["x",null]}`, "command must be a list of strings"},
		{"scuro_exec", `{"name":"job","command":["x"],"stdin":["a"]}`, "stdin must be a string"},
		{"scuro_exec", `{"name":"job","command":["x"],"timeout_seconds":"9"}`, "timeout_seconds must be an integer"},
		{"scuro_exec", `{"name":"job"}`, "command is required"},
		{"scuro_exec", `{"name":null,"command":["x"]}`, "name is required"},
		{"scuro_start", `{"policy":"job","image":true}`, "image must be a string"},
		{"scuro_copy_in", `{"name":"job"}`, "source is required"},
	} {
		if text, isErr := call(t, s, c.tool, c.args); !isErr || text != c.want {
			t.Errorf("%s %s: %q %v, want %q", c.tool, c.args, text, isErr, c.want)
		}
	}
	if len(f.calls) != 0 {
		t.Errorf("ran %v", f.calls)
	}
	if text, isErr := call(t, s, "scuro_exec", `{"name":"job","command":["x"],"dir":null,"stdin":null}`); isErr {
		t.Errorf("an optional argument that is null: %q", text)
	}
}

func TestMCPRefusesWhatIsNotARequest(t *testing.T) {
	s := newTestServer(false, "", false, "", &fakeRun{})
	r := mcpTalk(t, s,
		`{"id":1,"method":"ping"}`,
		`{"jsonrpc":"1.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3}`,
		`{"jsonrpc":"2.0","id":"four","method":"ping"}`)
	for _, id := range []string{"1", "2", "3"} {
		if e, _ := r[id]["error"].(map[string]any); e["code"] != float64(-32600) {
			t.Errorf("request %s: %v", id, r[id])
		}
	}
	if r[`"four"`]["result"] == nil {
		t.Errorf("a string id: %v", r)
	}
	for _, line := range []string{`{"jsonrpc":"2.0","id":{},"method":"ping"}`, `{"jsonrpc":"2.0","id":null,"method":"ping"}`, `[]`, `7`} {
		if e, _ := mcpTalk(t, s, line)["null"]["error"].(map[string]any); e["code"] != float64(-32600) {
			t.Errorf("%s was not refused", line)
		}
	}
}

// mcpSession runs a server on pipes, so a test can answer in its own order.
type mcpSession struct {
	t     *testing.T
	in    *io.PipeWriter
	lines *bufio.Scanner
	ended chan error
}

func startMCPSession(t *testing.T, s *mcpServer) *mcpSession {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	m := &mcpSession{t: t, in: inW, lines: bufio.NewScanner(outR), ended: make(chan error, 1)}
	go func() {
		err := s.serve(inR, outW)
		outW.Close()
		m.ended <- err
	}()
	t.Cleanup(func() { inW.Close(); outR.Close() })
	return m
}

func (m *mcpSession) send(line string) { io.WriteString(m.in, line+"\n") }

func (m *mcpSession) next() map[string]any {
	m.t.Helper()
	if !m.lines.Scan() {
		m.t.Fatal("the server ended")
	}
	var r map[string]any
	if err := json.Unmarshal(m.lines.Bytes(), &r); err != nil {
		m.t.Fatal(err)
	}
	return r
}

const slowExec = `{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"scuro_exec","arguments":{"name":"job","command":["x"]}}}`

// With every worker busy, the server still answers what needs no worker, and a
// cancelled call frees its worker and gets no answer.
func TestMCPAnswersAndCancelsWhileEveryWorkerIsBusy(t *testing.T) {
	s := newTestServer(true, "", true, "", &fakeRun{})
	running := make(chan struct{}, mcpMaxCalls)
	s.run = func(ctx context.Context, _ []string, _ io.Reader, _ string) (string, string, int) {
		running <- struct{}{}
		<-ctx.Done()
		return "", "cancelled", 1
	}
	m := startMCPSession(t, s)
	for id := 1; id <= mcpMaxCalls; id++ {
		m.send(fmt.Sprintf(slowExec, id))
	}
	for range mcpMaxWorkers {
		<-running
	}
	m.send(`{"jsonrpc":"2.0","id":100,"method":"ping"}`)
	if r := m.next(); r["id"] != float64(100) || r["result"] == nil {
		t.Fatalf("ping: %v", r)
	}
	m.send(fmt.Sprintf(slowExec, 101))
	if r := m.next(); r["id"] != float64(101) || r["error"] == nil {
		t.Fatalf("a call over the limit: %v", r)
	}
	m.send(fmt.Sprintf(slowExec, 1))
	if r := m.next(); r["id"] != float64(1) || r["error"] == nil {
		t.Fatalf("a second call with the id of a running one: %v", r)
	}
	for id := 1; id <= mcpMaxCalls; id++ {
		m.send(fmt.Sprintf(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":%d}}`, id))
	}
	m.send(`{"jsonrpc":"2.0","id":102,"method":"ping"}`)
	if r := m.next(); r["id"] != float64(102) {
		t.Fatalf("a cancelled call was answered: %v", r)
	}
	// The id of a cancelled call can be used again.
	m.send(fmt.Sprintf(slowExec, 1))
	<-running
	m.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}`)
	m.in.Close()
	if err := <-m.ended; err != nil {
		t.Fatal(err)
	}
}

// The commands behind the tools share no state, so calls can run at the same
// time. The race detector checks this.
func TestMCPRunsCommandsAtTheSameTime(t *testing.T) {
	vmCLIBackend(t, []helperipc.VMInfo{{Name: "job", Instance: "a", State: helperipc.StateRunning}}, func(c net.Conn, _ helperipc.Request) {
		proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{}, helperipc.MaxFrame)
	})
	s := newMCPServer(false, "", false, "", io.Discard)
	var lines []string
	for id := range 24 {
		tool := []string{"scuro_list_vms", "scuro_firewall", "scuro_list_images", "scuro_peers"}[id%4]
		lines = append(lines, fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"%s"}}`, id, tool))
	}
	if r := mcpTalk(t, s, lines...); len(r) != len(lines) {
		t.Fatalf("%d answers to %d calls", len(r), len(lines))
	}
}

func TestMCPEndsWithItsClient(t *testing.T) {
	s := newTestServer(true, "", true, "", &fakeRun{})
	running, stopped := make(chan struct{}), make(chan struct{})
	s.run = func(ctx context.Context, _ []string, _ io.Reader, _ string) (string, string, int) {
		close(running)
		<-ctx.Done()
		close(stopped)
		return "", "", 1
	}
	m := startMCPSession(t, s)
	m.send(fmt.Sprintf(slowExec, 1))
	<-running
	m.in.Close()
	answers := make(chan string, 1)
	go func() {
		var got string
		for m.lines.Scan() {
			got += m.lines.Text()
		}
		answers <- got
	}()
	select {
	case <-m.ended:
	case <-time.After(mcpEndGrace + mcpEndLimit + 5*time.Second):
		t.Fatal("the server waits for a client that is gone")
	}
	select {
	case <-stopped:
	default:
		t.Fatal("the call was not cancelled")
	}
	if got := <-answers; got != "" {
		t.Errorf("a client that is gone got %s", got)
	}
}

func TestMCPLongLineIsRefusedNotFatal(t *testing.T) {
	s := newTestServer(false, "", false, "", &fakeRun{})
	big := `{"jsonrpc":"2.0","id":9,"method":"ping","params":{"x":"` + strings.Repeat("a", mcpMaxLine) + `"}}`
	r := mcpTalk(t, s, big, `{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	if r["2"]["result"] == nil {
		t.Fatalf("the server did not carry on after a long line: %v", r)
	}
}

func TestMCPPolicyCheckUsesATemporaryFile(t *testing.T) {
	var seen string
	s := newMCPServer(false, "", false, "", io.Discard)
	runs, rc := 0, 0
	s.run = func(_ context.Context, args []string, in io.Reader, expected string) (string, string, int) {
		runs++
		seen = args[len(args)-1]
		b, err := os.ReadFile(seen)
		if err != nil || !strings.Contains(string(b), "workbench") {
			t.Errorf("the temporary policy file is wrong: %v %q", err, b)
		}
		return `{"files":[{"file":"` + seen + `","valid":true}]}`, "", rc
	}
	// An invalid policy is an answer too, and is checked once.
	for rc = range 2 {
		runs = 0
		text, isErr := call(t, s, "scuro_policy_check", `{"policy":"{\"name\":\"workbench\"}"}`)
		if isErr || strings.Contains(text, seen) || !strings.Contains(text, `"file":"policy"`) || runs != 1 {
			t.Errorf("exit status %d: %q %v after %d runs", rc, text, isErr, runs)
		}
	}
	if _, err := os.Stat(seen); err == nil {
		t.Error("the temporary file was left behind")
	}
}

// A9: readiness is the agent's own check bound to the started instance,
// under one deadline. Each way it can end has its own value, and only a
// passed check reads "ready".
func TestMCPStartSaysWhatTheReadinessCheckSaw(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{nil, commandsReady},
		{&execWaitError{reason: execWaitOff, err: errors.New(proto.MsgHostExecOff)}, "not_allowed"},
		{&execWaitError{reason: execWaitChanged, err: errors.New("job stopped or changed")}, "stopped"},
		{&execWaitError{reason: execWaitTimeout, err: errors.New("job did not become command-ready")}, "not_ready"},
		{errors.New("an error of no known kind"), "not_ready"},
	} {
		s := newTestServer(true, "", false, "", &fakeRun{})
		s.run = func(_ context.Context, args []string, in io.Reader, expected string) (string, string, int) {
			if args[0] == "exec" {
				t.Errorf("readiness ran a command in the guest: %q", args)
			}
			return `{"schema_version":1,"name":"job","vm":{"name":"job","instance":"instance-job"}}`, "", 0
		}
		var asked []string
		s.waitExec = func(name, expected string, wait time.Duration) error {
			asked = append(asked, name+"/"+expected)
			if wait != mcpReadyLimit {
				t.Errorf("wait %s, want one deadline of %s", wait, mcpReadyLimit)
			}
			return c.err
		}
		text, isErr := call(t, s, "scuro_start", `{"policy":"job"}`)
		if isErr || !strings.Contains(text, `"commands":"`+c.want+`"`) {
			t.Errorf("%v: %s", c.err, text)
		}
		if !slices.Equal(asked, []string{"job/instance-job"}) {
			t.Errorf("asked %q, want one wait bound to the started instance", asked)
		}
	}
}

func TestMCPPropagatesInstanceForCommandsCopiesAndLifecycle(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "in"), []byte("dummy"), 0o600)
	s := newTestServer(true, "job", false, dir, &fakeRun{})
	seen := []string{}
	s.run = func(_ context.Context, args []string, in io.Reader, expected string) (string, string, int) {
		if args[0] == "create" {
			return `{"name":"job","vm":{"name":"job","instance":"original"}}`, "", 0
		}
		seen = append(seen, expected)
		return `{}`, "", 0
	}
	s.copyIn = func(_ context.Context, _, _, _, expected string) error { seen = append(seen, expected); return nil }
	s.copyOut = s.copyIn
	s.waitExec = func(_, expected string, _ time.Duration) error { seen = append(seen, expected); return nil }
	for _, x := range [][2]string{
		{"scuro_start", `{"policy":"job"}`},
		{"scuro_exec", `{"name":"job","command":["true"]}`},
		{"scuro_copy_in", `{"name":"job","source":"in"}`},
		{"scuro_copy_out", `{"name":"job","source":"/scratch/out"}`},
		{"scuro_stop", `{"name":"job"}`},
		{"scuro_remove", `{"name":"job"}`},
	} {
		if text, bad := call(t, s, x[0], x[1]); bad {
			t.Fatalf("%s: %s", x[0], text)
		}
	}
	if len(seen) != 6 {
		t.Fatalf("missing scoped calls: %v", seen)
	}
	for _, expected := range seen {
		if expected != "original" {
			t.Fatalf("lost session instance: %v", seen)
		}
	}
}

func TestMCPDoesNotAcquireAnUnidentifiedStartOrCopyThroughAnOutsideFolder(t *testing.T) {
	s := newTestServer(true, "", false, "", &fakeRun{out: map[string]string{"create": `{"name":"job"}`}})
	if _, bad := call(t, s, "scuro_start", `{"policy":"job"}`); !bad {
		t.Fatal("unidentified start accepted")
	}
	if _, bad := call(t, s, "scuro_stop", `{"name":"job"}`); !bad {
		t.Fatal("unidentified start granted lifecycle authority")
	}
	dir, outside := t.TempDir(), t.TempDir()
	os.Symlink(outside, filepath.Join(dir, "job"))
	s = newTestServer(true, "", false, dir, &fakeRun{})
	s.started["job"] = "original"
	s.copyOut = func(context.Context, string, string, string, string) error {
		t.Fatal("copied through an outside result directory")
		return nil
	}
	if _, bad := call(t, s, "scuro_copy_out", `{"name":"job","source":"/scratch/out"}`); !bad {
		t.Fatal("outside result directory accepted")
	}
}

// Every tool the server can offer must be in the agent guide, and the guide
// must say that the tool limits are not a boundary against a shell.
func TestMCPToolsAreDocumented(t *testing.T) {
	b, err := os.ReadFile("../../docs/agents.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	for _, tool := range mcpTools {
		if !strings.Contains(doc, "`"+tool.name+"`") {
			t.Errorf("docs/agents.md does not list the MCP tool %s", tool.name)
		}
	}
	for _, want := range []string{"apply to calls through the **MCP server**", "An AI agent with a shell can run `scuro` itself", "sees the names of the other VMs", "sudo scuro user add NAME"} {
		if !strings.Contains(doc, want) {
			t.Errorf("docs/agents.md must state the shell boundary: missing %q", want)
		}
	}
	if !strings.Contains(strings.Join(strings.Fields(mcpUsage), " "), "guest kernels") {
		t.Error("mcp usage text does not mention the kernel ls tool")
	}
}

// A4: scuro_remove goes through the real dispatcher in both modes. It never
// falls through to the terminal question, removes only the reviewed
// definition (and the session's instance), and says what stays.
func TestMCPRemoveThroughTheDispatcher(t *testing.T) {
	for _, expected := range []string{"", "i1"} {
		f := newFakeVMs(t)
		t.Setenv("HOME", t.TempDir())
		f.saved["job"] = "work"
		var out, errb bytes.Buffer
		if rc := mcpDispatchInstance(context.Background(), []string{"rm", "-json", "job"}, nil, &out, &errb, expected); rc != 0 {
			t.Fatalf("expected %q: rc %d\n%s", expected, rc, errb.String())
		}
		if f.removed.Name != "job" || f.removed.ExpectedDefinition != "def-job" || f.removed.ExpectedInstance != expected {
			t.Fatalf("remove request %+v", f.removed)
		}
		var got map[string]any
		if err := json.Unmarshal(out.Bytes(), &got); err != nil || got["action"] != "rm" || got["definition"] != "def-job" {
			t.Fatalf("%v %s", err, out.String())
		}
		for _, key := range []string{"vault", "disk", "rules_that_stay", "removed_from_projects", "project_issues", "unknown"} {
			if _, ok := got[key]; !ok {
				t.Errorf("reply lacks %s: %s", key, out.String())
			}
		}
		if strings.Contains(errb.String(), "-y") {
			t.Errorf("asked for a terminal confirmation: %s", errb.String())
		}
	}
	// A running VM, an unknown name and an unreadable list remove nothing.
	f := newFakeVMs(t)
	t.Setenv("HOME", t.TempDir())
	f.running = &helperipc.VMInfo{Name: "job", Instance: "i1", State: helperipc.StateRunning}
	f.saved["job"] = "work"
	for _, c := range []struct {
		name, listErr, want string
	}{
		{"job", "", "Only a stopped VM can be removed"},
		{"other", "", "No saved VM has the hostname other"},
		{"job", "daemon busy", "Cannot read the VM list"},
	} {
		f.listErr = c.listErr
		var out, errb bytes.Buffer
		if rc := mcpDispatchInstance(context.Background(), []string{"rm", "-json", c.name}, nil, &out, &errb, ""); rc != 1 || out.Len() != 0 || !strings.Contains(errb.String(), c.want) {
			t.Errorf("%s: rc %d %q %q", c.name, rc, out.String(), errb.String())
		}
	}
	if f.did("remove") {
		t.Errorf("removed: %v", f.ops)
	}
}
