package cli

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"scuro/internal/helperipc"
)

func TestJSONFlag(t *testing.T) {
	rest, ok := jsonFlag([]string{"ls", "--json"})
	if !ok || len(rest) != 1 || rest[0] != "ls" {
		t.Fatalf("got %v %v", rest, ok)
	}
	if rest, ok := jsonFlag([]string{"ls"}); ok || len(rest) != 1 {
		t.Fatalf("got %v %v", rest, ok)
	}
	for args, want := range map[string]struct {
		rest string
		on   bool
	}{
		"ls -json=true":          {"ls", true},
		"ls -json=false":         {"ls", false},
		"-json ls --json=0":      {"ls", false},
		"ls -json=maybe":         {"ls -json=maybe", false},
		"-json -- box -json":     {"-- box -json", true},
		"-- box -json":           {"-- box -json", false},
		"json -jsonx":            {"json -jsonx", false},
		"-policy=json.json name": {"-policy=json.json name", false},
	} {
		if rest, on := jsonFlag(strings.Fields(args)); strings.Join(rest, " ") != want.rest || on != want.on {
			t.Errorf("%s: got %v %v", args, rest, on)
		}
	}
}

func TestWriteJSONObjectWithoutFields(t *testing.T) {
	var out, errb bytes.Buffer
	rc := writeJSONObject(&out, &errb, map[string]any{})
	var got map[string]any
	if rc != 0 || json.Unmarshal(out.Bytes(), &got) != nil || len(got) != 1 {
		t.Fatalf("rc %d, output %s", rc, out.String())
	}
}

func TestWriteJSONEmptyListAndSchema(t *testing.T) {
	var out, errb bytes.Buffer
	if rc := writeJSON[helperipc.VMInfo](&out, &errb, "vms", nil); rc != 0 {
		t.Fatalf("rc %d: %s", rc, errb.String())
	}
	var got struct {
		Schema int                `json:"schema_version"`
		VMs    []helperipc.VMInfo `json:"vms"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("%v in %s", err, out.String())
	}
	if got.Schema != listSchemaVersion || got.VMs == nil {
		t.Fatalf("got %+v from %s", got, out.String())
	}
	if !strings.HasPrefix(out.String(), "{\n  \"schema_version\": 1,") {
		t.Fatalf("schema_version is not first: %s", out.String())
	}
}

func TestFirewallShowJSON(t *testing.T) {
	var out, errb bytes.Buffer
	rc := writeJSONObject(&out, &errb, map[string]any{"host_ports": []int{8080}, "internal_ranges": []string{}})
	var got map[string]any
	if rc != 0 || json.Unmarshal(out.Bytes(), &got) != nil || len(got) != 3 {
		t.Fatalf("rc %d, output %s", rc, out.String())
	}
}

func startText(v helperipc.VMInfo) string {
	var out bytes.Buffer
	writeStartSummary(&out, v)
	return out.String()
}

func TestStartSummary(t *testing.T) {
	got := startText(helperipc.VMInfo{
		Name: "web", Image: "debian", Release: 3, Kernel: "6.18.64-scuro-cpu",
		Spec:      &helperipc.VMSpec{VCPUs: 2, MemoryMiB: 2048, ScratchMiB: 4096, VaultMiB: 20480, Egress: 3, Routes: 1},
		GPUs:      []string{"0000:01:00.0", "0000:01:00.1"},
		HostPorts: []int{22, 2222},
		Channel:   "secure", Scratch: helperipc.ScratchEncrypted,
		TPM: helperipc.TPMMeasured, EndToEnd: helperipc.EndToEndOn,
	})
	want := "    Image       debian\n" +
		"    Release     3\n" +
		"    Kernel      6.18.64-scuro-cpu\n" +
		"    vCPUs       2\n" +
		"    Memory      2.0 GiB\n" +
		"    Scratch     4.0 GiB\n" +
		"    Vault       20.0 GiB\n" +
		"    GPU         0000:01:00.0\n" +
		"                0000:01:00.1\n" +
		"    Host port   22\n" +
		"                2222\n" +
		"    Egress      3 rules\n" +
		"    Routes      1 rule\n" +
		"    Network     vSock only\n" +
		"    Channel     Secure\n" +
		"    E2E         On\n" +
		"    Encryption  Encrypted\n" +
		"    TPM         Measured\n"
	if got != want {
		t.Errorf("full:\n%s\nwant:\n%s", got, want)
	}

	got = startText(helperipc.VMInfo{Name: "web", Spec: &helperipc.VMSpec{VCPUs: 1, MemoryMiB: 512, Egress: 2, FullInternet: true}})
	if !strings.Contains(got, "    Egress      Full Internet. This VM can send data to any site\n") || strings.Contains(got, "2 rules") {
		t.Errorf("full Internet:\n%s", got)
	}

	got = startText(helperipc.VMInfo{
		Name: "web", Channel: "waiting", Scratch: helperipc.ScratchEncrypted,
		TPM: helperipc.TPMWaiting, EndToEnd: helperipc.EndToEndOn,
	})
	want = "    Network     vSock only\n" +
		"    Channel     Pending\n" +
		"    E2E         On\n" +
		"    Encryption  Encrypted\n" +
		"    TPM         Pending\n"
	if got != want {
		t.Errorf("pending:\n%s\nwant:\n%s", got, want)
	}

	got = startText(helperipc.VMInfo{
		Name: "lab", Channel: "plaintext", Scratch: helperipc.ScratchPlain,
		Inspect: helperipc.InspectOff, ChecksOff: []string{helperipc.CheckDiskHash, helperipc.CheckRollback},
	})
	want = "    Network     vSock only\n" +
		"    Channel     Plaintext\n" +
		"    E2E         Off\n" +
		"    Encryption  Plain\n" +
		"    TPM         -\n" +
		"    Inspect     Off\n" +
		"    Disk Hash   Off\n" +
		"    Rollback    Off\n"
	if got != want {
		t.Errorf("all off:\n%s\nwant:\n%s", got, want)
	}

	got = startText(helperipc.VMInfo{Name: "imp", NoAgent: true, Channel: "none"})
	want = "    Network     None\n" +
		"    Channel     None\n" +
		"    E2E         Off\n" +
		"    Encryption  -\n" +
		"    TPM         -\n"
	if got != want {
		t.Errorf("imported:\n%s\nwant:\n%s", got, want)
	}
}

func TestWriteStartedReportsSettledValues(t *testing.T) {
	old := settleStart
	defer func() { settleStart = old }()
	settleStart = func(v helperipc.VMInfo) (helperipc.VMInfo, bool) {
		v.Channel, v.TPM = "secure", helperipc.TPMMeasured
		return v, true
	}
	var out bytes.Buffer
	writeStarted(&out, []helperipc.VMInfo{{Name: "web", Channel: "waiting", TPM: helperipc.TPMWaiting, Scratch: helperipc.ScratchEncrypted, EndToEnd: helperipc.EndToEndOn}}, "started")
	want := "OK: Started web\n" +
		"    Network     vSock only\n" +
		"    Channel     Secure\n" +
		"    E2E         On\n" +
		"    Encryption  Encrypted\n" +
		"    TPM         Measured\n"
	if out.String() != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out.String(), want)
	}
}

// A VM can stop while the start still waits for its channel. The rows would
// then say that it is pending.
func TestWriteStartedOfAVMThatStopped(t *testing.T) {
	started := helperipc.VMInfo{Name: "web", Instance: "boot-1", Channel: "waiting"}
	for name, c := range map[string]struct {
		now  []helperipc.VMInfo
		want string
	}{
		"stopped":  {nil, "Warning: The VM web has already stopped. Read its log: scuro logs web\n"},
		"new boot": {[]helperipc.VMInfo{{Name: "web", Instance: "boot-2", Channel: "secure"}}, "Warning: The VM web has already stopped. Read its log: scuro logs web\n"},
		"runs":     {[]helperipc.VMInfo{{Name: "web", Instance: "boot-1", Channel: "secure"}}, "    Channel     Secure\n"},
	} {
		t.Run(name, func(t *testing.T) {
			scriptedDaemonLists(t, func(helperipc.Request) helperipc.Response { return helperipc.Response{VMs: c.now} }, true)
			var out bytes.Buffer
			writeStarted(&out, []helperipc.VMInfo{started}, "started")
			if got := out.String(); !strings.HasPrefix(got, "OK: Started web\n") || !strings.Contains(got, c.want) ||
				strings.Contains(got, "stopped") == strings.Contains(got, "Network") {
				t.Errorf("got:\n%s", got)
			}
		})
	}
}

func TestCompletionCoversCommands(t *testing.T) {
	seen := map[string]bool{}
	for path := range completionCmds {
		if sep := strings.LastIndexByte(path, ' '); sep >= 0 {
			parent := path[:sep]
			if _, ok := completionCmds[parent]; !ok {
				t.Errorf("completion path %q has no parent %q", path, parent)
			}
			continue
		}
		seen[path] = true
		if !strings.Contains(usage, "\n  "+path+" ") && !strings.Contains(usage, "| "+path+" ") {
			t.Errorf("completion offers %q, which the command list does not show", path)
		}
	}
	// Every command in the list is completed.
	for _, line := range strings.Split(usage, "\n") {
		if !strings.HasPrefix(line, "  ") || strings.HasPrefix(line, "   ") {
			continue
		}
		if name := strings.Fields(line)[0]; !seen[name] {
			t.Errorf("the command list shows %q, which completion does not offer", name)
		}
	}
	for _, sh := range []string{"bash", "zsh", "fish"} {
		var out, errb bytes.Buffer
		if rc := completionScript([]string{sh}, &out, &errb); rc != 0 || out.Len() == 0 {
			t.Errorf("completion %s: rc %d", sh, rc)
		}
	}
	if rc := completionScript(nil, &bytes.Buffer{}, &bytes.Buffer{}); rc != 2 {
		t.Errorf("no shell given: rc %d, want 2", rc)
	}
}
