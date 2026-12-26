package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"

	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

func TestCreateStartJSONAttributesTheStartResponseRatherThanAReusedName(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "job.json")
	os.WriteFile(path, []byte(`{"version":1,"name":"job","image":{"min_tier":"native"},"resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},"network":{}}`), 0o600)
	for _, advanced := range []bool{false, true} {
		vaultCLIBackend(t, func(c net.Conn, req helperipc.Request) {
			var resp helperipc.Response
			switch req.Op {
			case helperipc.OpImages:
			case helperipc.OpStartPlan:
				resp.StartPlan = &helperipc.StartPlan{Name: "job", Image: "base"}
			case helperipc.OpCreate:
				resp.VMs = []helperipc.VMInfo{{Name: "job", Definition: "d1"}}
			case helperipc.OpStartSaved, helperipc.OpStart:
				if req.Op == helperipc.OpStartSaved && req.ExpectedDefinition != "d1" {
					t.Errorf("boot without the saved definition: %+v", req)
				}
				resp.VMs = []helperipc.VMInfo{{Name: "job", Instance: "original", Image: "base", Definition: "d1"}}
			default:
				t.Errorf("start result made another request: %+v", req)
			}
			proto.WriteMax(c, daemon.TypeResponse, resp, helperipc.MaxFrame)
		})
		args := []string{"-json", "-start", "-hostname", "job", "-from", path, "-image", "base", "Job"}
		if advanced {
			args = append([]string{"-forget-on-stop"}, args...)
		}
		var out, errb bytes.Buffer
		if rc := createCmd(args, &out, &errb); rc != 0 {
			t.Fatalf("%d: %s", rc, errb.String())
		}
		var got struct{ VM helperipc.VMInfo }
		if json.Unmarshal(out.Bytes(), &got) != nil || got.VM.Instance != "original" {
			t.Fatalf("%s", out.String())
		}
	}
}

func TestMCPInstanceReachesDaemonForExecStopAndRemoval(t *testing.T) {
	for _, command := range []string{"exec", "stop", "rm"} {
		t.Run(command, func(t *testing.T) {
			// The removal review reads the lists first.
			stopped := []helperipc.VMInfo{{Name: "job", State: helperipc.StateStopped, Definition: "d1"}}
			vmCLIBackend(t, stopped, func(c net.Conn, req helperipc.Request) {
				var resp helperipc.Response
				switch req.Op {
				case helperipc.OpVaults, helperipc.OpDisks, helperipc.OpNetwork:
				default:
					if req.Name != "job" || req.ExpectedInstance != "original" {
						t.Errorf("lost exact instance: %+v", req)
					}
				}
				proto.WriteMax(c, daemon.TypeResponse, resp, helperipc.MaxFrame)
				if command == "exec" {
					proto.WriteExecFrame(c, proto.ExecExit, proto.ExecStatus(0))
				}
			})
			args := []string{command, "-json", "job"}
			if command == "exec" {
				args = append(args, "--", "true")
			}
			var out, errb bytes.Buffer
			if rc := mcpDispatchInstance(context.Background(), args, nil, &out, &errb, "original"); rc != 0 {
				t.Fatalf("%d: %s", rc, errb.String())
			}
		})
	}
}

func TestMCPTimeoutIsReportedAs124InJSON(t *testing.T) {
	vaultCLIBackend(t, func(c net.Conn, req helperipc.Request) {
		proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{}, helperipc.MaxFrame)
		io.Copy(io.Discard, c) // a guest that never completes, until the host deadline closes it
	})
	var out, errb bytes.Buffer
	if rc := execInstance(context.Background(), []string{"-json", "-t", "1", "job", "--", "sleep", "30"}, nil, &out, &errb, "original"); rc != 0 {
		t.Fatalf("%d: %s", rc, errb.String())
	}
	var result execJSON
	if json.Unmarshal(out.Bytes(), &result) != nil || !result.TimedOut || result.ExitCode != 124 {
		t.Fatalf("%s", out.String())
	}
}
