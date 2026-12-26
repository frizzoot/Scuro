package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scuro/internal/daemon"
	"scuro/internal/fit"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

func TestStartDryRunReportsShortfallAsJSON(t *testing.T) {
	vaultCLIBackend(t, func(c net.Conn, req helperipc.Request) {
		if req.Op != helperipc.OpStartPlan || req.Name != "box" {
			t.Errorf("request: %+v", req)
		}
		plan := &helperipc.StartPlan{
			Name: "box", Image: "base",
			Capacity: fit.Assessment{GuestMemoryMiB: 2048, Problems: []string{"Insufficient memory"}},
		}
		proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{StartPlan: plan}, helperipc.MaxFrame)
	})
	var out, errOut bytes.Buffer
	status := run([]string{"start", "-dry-run", "-json", "box"}, &out, &errOut)
	var result struct {
		Plan helperipc.StartPlan
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.Plan.Name != "box" || len(result.Plan.Capacity.Problems) != 1 {
		t.Fatalf("result %q, error %v", out.String(), err)
	}
	if status != 1 || !strings.Contains(errOut.String(), "Insufficient memory") {
		t.Fatalf("status %d, stderr %q", status, errOut.String())
	}
}

func TestStartNamesTheReviewedDefinition(t *testing.T) {
	var seen []helperipc.Request
	vaultCLIBackend(t, func(c net.Conn, req helperipc.Request) {
		seen = append(seen, req)
		proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{Error: "replaced"}, helperipc.MaxFrame)
	})
	for _, c := range []struct {
		args []string
		op   string
	}{
		{[]string{"start", "-definition", "d1", "-json", "box"}, helperipc.OpStartSaved},
		{[]string{"start", "-dry-run", "-definition", "d1", "box"}, helperipc.OpStartPlan},
	} {
		seen = nil
		var out, errb bytes.Buffer
		if rc := run(c.args, &out, &errb); rc != 1 || out.Len() != 0 {
			t.Errorf("%v: rc %d, output %q", c.args, rc, out.String())
		}
		if len(seen) != 1 || seen[0].Op != c.op || seen[0].ExpectedDefinition != "d1" {
			t.Errorf("%v sent %+v", c.args, seen)
		}
	}
	seen = nil
	var out, errb bytes.Buffer
	if rc := run([]string{"start", "-definition", "", "box"}, &out, &errb); rc != 2 || len(seen) != 0 {
		t.Errorf("an empty definition: rc %d, requests %+v", rc, seen)
	}
}

func TestLifecycleJSONPrintsOneObjectAndHoldsBackText(t *testing.T) {
	run := func(args []string, stdout, stderr io.Writer) int {
		io.WriteString(stdout, "OK: stopped box\n")
		return 0
	}
	var out, errb bytes.Buffer
	rc := lifecycleJSON("stop", lastArg, run)([]string{"-json", "-t", "5", "box"}, &out, &errb)
	if rc != 0 {
		t.Fatalf("rc %d", rc)
	}
	var got map[string]any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("%v: %q", err, out.String())
	}
	if got["schema_version"] != float64(1) || got["action"] != "stop" || got["name"] != "box" {
		t.Fatalf("%v", got)
	}
	if strings.Contains(out.String(), "OK:") {
		t.Fatal("the text output leaked into the JSON")
	}
}

func TestPolicyApplyJSONKeepsSaveFailureVisible(t *testing.T) {
	var out, errb bytes.Buffer
	rc := writePolicyApplyJSON(&out, &errb, "box", &helperipc.ApplyResult{Live: true, Closed: 2, SaveFailed: true}, "")
	if rc != 1 || !strings.Contains(errb.String(), "could not be saved") {
		t.Fatalf("rc %d, stderr %q", rc, errb.String())
	}
	var got struct {
		Schema     int      `json:"schema_version"`
		Live       bool     `json:"live"`
		Changes    []string `json:"changes"`
		Closed     int      `json:"closed"`
		SaveFailed bool     `json:"save_failed"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.Schema != 1 || !got.Live ||
		got.Changes == nil || len(got.Changes) != 0 || got.Closed != 2 || !got.SaveFailed {
		t.Fatalf("output %q, err %v", out.String(), err)
	}
}

func TestLifecycleJSONFailureHasNoJSON(t *testing.T) {
	run := func(args []string, stdout, stderr io.Writer) int {
		io.WriteString(stderr, "Error: no such VM\n")
		return 1
	}
	var out, errb bytes.Buffer
	if rc := lifecycleJSON("rm", lastArg, run)([]string{"--json", "box"}, &out, &errb); rc != 1 || out.Len() != 0 || !strings.Contains(errb.String(), "no such VM") {
		t.Fatalf("rc %d out %q err %q", rc, out.String(), errb.String())
	}
}

func TestLifecycleJSONWithoutFlagIsUnchanged(t *testing.T) {
	var seen []string
	run := func(args []string, stdout, stderr io.Writer) int {
		seen = args
		io.WriteString(stdout, "text\n")
		return 0
	}
	var out bytes.Buffer
	lifecycleJSON("stop", lastArg, run)([]string{"box"}, &out, io.Discard)
	if out.String() != "text\n" || len(seen) != 1 {
		t.Fatalf("out %q args %v", out.String(), seen)
	}
}

func TestPolicyJSON(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.json")
	bad := filepath.Join(dir, "bad.json")
	os.WriteFile(good, []byte(`{"version":1,"name":"g","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},"network":{"host_exec":true}}`), 0o644)
	os.WriteFile(bad, []byte(`{"version":1,"bogus":true}`), 0o644)
	var out, errb bytes.Buffer
	if rc := policyCmd([]string{"check", "-json", good, bad}, &out, &errb); rc != 1 {
		t.Fatalf("rc %d", rc)
	}
	var chk struct {
		Files []struct {
			Valid bool   `json:"valid"`
			Error string `json:"error"`
		} `json:"files"`
	}
	if err := json.Unmarshal(out.Bytes(), &chk); err != nil || len(chk.Files) != 2 || !chk.Files[0].Valid || chk.Files[1].Valid || chk.Files[1].Error == "" {
		t.Fatalf("%v %s", err, out.String())
	}
	out.Reset()
	if rc := policyCmd([]string{"show", "-json", good}, &out, &errb); rc != 0 || !strings.Contains(out.String(), `"host_exec": true`) || !strings.Contains(out.String(), `"hash"`) {
		t.Fatalf("rc %d %s", rc, out.String())
	}
}

// A6: restart -json carries the start reply's row, also when a later list
// would fail or name another boot, and a reply without one new boot is an
// unknown outcome.
func TestRestartJSONCarriesTheStartReply(t *testing.T) {
	for _, c := range []struct {
		vms  []helperipc.VMInfo
		rc   int
		want string
	}{
		{[]helperipc.VMInfo{{Name: "box", Instance: "new-boot"}}, 0, "new-boot"},
		{nil, 1, ""},
		{[]helperipc.VMInfo{{Name: "box"}}, 1, ""},
		{[]helperipc.VMInfo{{Name: "other", Instance: "x"}}, 1, ""},
	} {
		vaultCLIBackend(t, func(conn net.Conn, req helperipc.Request) {
			var resp helperipc.Response
			switch req.Op {
			case helperipc.OpRestart:
				if req.Name != "box" || req.ExpectedInstance != "old-boot" {
					t.Errorf("restart request %+v", req)
				}
				resp.VMs = c.vms
			default:
				resp.Error = "the list cannot be read"
			}
			proto.WriteMax(conn, daemon.TypeResponse, resp, helperipc.MaxFrame)
		})
		var out, errb bytes.Buffer
		rc := restartCmd([]string{"-json", "-instance", "old-boot", "box"}, &out, &errb)
		if rc != c.rc {
			t.Fatalf("%+v: rc %d\n%s", c.vms, rc, errb.String())
		}
		if rc != 0 {
			if out.Len() != 0 || !strings.Contains(errb.String(), "does not confirm the new boot") {
				t.Errorf("%+v: %q %q", c.vms, out.String(), errb.String())
			}
			continue
		}
		var got struct {
			Action, Name string
			VM           helperipc.VMInfo
		}
		if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.Action != "restart" || got.VM.Instance != c.want {
			t.Errorf("%v %s", err, out.String())
		}
	}
}
