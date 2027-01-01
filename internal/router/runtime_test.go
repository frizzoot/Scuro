package router

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"scuro/internal/credential"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/proto"
	"scuro/internal/strictjson"
)

func captureRuntime(t *testing.T, v *VM) *[]byte {
	t.Helper()
	var data []byte
	v.ConfigureRuntime(false, false, func(b []byte) error { data = append([]byte(nil), b...); return nil })
	if err := v.SaveRuntime(); err != nil {
		t.Fatal(err)
	}
	return &data
}
func runtimeInfo(v *VM) helperipc.VMInfo {
	owner := v.Owner
	info := helperipc.VMInfo{Name: v.Name, Instance: "same-live-instance", CID: v.CID, PID: 123, OwnerUID: &owner, Image: "base", State: helperipc.StateRunning}
	if v.EndToEnd {
		info.EndToEnd = helperipc.EndToEndOn
	}
	if v.HasTPM {
		info.TPM = helperipc.TPMAttached
	}
	return info
}

func TestRuntimeRestoresPinnedAgentAcrossRealTLS(t *testing.T) {
	h := newSecureHarness(t)
	v := h.vms["agent"]
	data := captureRuntime(t, v)
	if code := h.enroll(t, "agent", h.agentID); code != proto.CodeOK {
		t.Fatal(code)
	}
	restored, _, _, err := RestoreRuntime(runtimeInfo(v), *data)
	if err != nil {
		t.Fatal(err)
	}
	h.vms["agent"] = restored
	if code := h.enroll(t, "agent", newID(t)); code != proto.CodeDenied {
		t.Fatal("restored pin accepted replacement", code)
	}
	if code := h.enroll(t, "agent", h.agentID); code != proto.CodeOK {
		t.Fatal("same agent identity lost", code)
	}
	if !restored.Key().Equal(h.agentID.Public) {
		t.Fatal("pinned key changed")
	}
}

func TestRuntimeRetainsInspectionCAAndLoginPlaceholderAcrossHTTPS(t *testing.T) {
	h := newROWith(t, basicPolicy)
	pair, err := credential.NewUsernamePassword("DUMMY-USER", "DUMMY-PASSWORD")
	if err != nil {
		t.Fatal(err)
	}
	h.r.Secrets = basicSecrets{fakeSecrets: fakeSecrets{owner: 1005}, record: pair}
	data := captureRuntime(t, h.vm)
	oldCA, _ := h.vm.InspectCA()
	placeholder := h.vm.Placeholders()[0]
	if bytes.Contains(*data, []byte("DUMMY-USER")) || bytes.Contains(*data, []byte("DUMMY-PASSWORD")) {
		t.Fatal("runtime record contains a credential value")
	}
	restored, _, _, err := RestoreRuntime(runtimeInfo(h.vm), *data)
	if err != nil {
		t.Fatal(err)
	}
	newCA, _ := restored.InspectCA()
	if !bytes.Equal(oldCA.pem, newCA.pem) || restored.Placeholders()[0] != placeholder {
		t.Fatal("guest trust or credential placeholder rotated")
	}
	h.vm = restored
	h.r.VMs = registry{"ro": restored}
	// Let the bounded cold rate bucket advance logically; no scheduling sleep.
	restored.last = time.Now().Add(-time.Second)
	restored.recoveredAt = time.Now().Add(-time.Second)
	c, err := h.tlsGuest(t, "example.com", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	br := bufio.NewReader(c)
	for _, password := range []string{"DUMMY-PASSWORD", "DUMMY-ROTATED"} {
		pair.Fields.Password = password
		h.r.Secrets = basicSecrets{fakeSecrets: fakeSecrets{owner: 1005}, record: pair}
		resp := send(t, c, br, fmt.Sprintf("GET /echo HTTP/1.1\r\nHost: example.com\r\nAuthorization: Basic %s\r\n\r\n", base64.StdEncoding.EncodeToString([]byte(placeholder+":"))))
		out := body(resp)
		auth, _ := pair.BasicValue()
		if resp.StatusCode != 200 || h.lastReq.Load().Header.Get("Authorization") != "Basic "+auth.Token || strings.Contains(out, auth.Token) || strings.Contains(resp.Header.Get("X-Echo"), auth.Token) {
			t.Fatal("restored credential swap/echo filtering failed")
		}
	}
}

func TestRuntimeCheckpointFailuresDoNotPublishIdentityOrPolicy(t *testing.T) {
	v := &VM{Name: "agent", Policy: mustPolicy(t, agentPolicy)}
	v.ConfigureRuntime(false, false, func([]byte) error { return errors.New("helper unavailable") })
	if v.EnrollIdentity(newID(t).Public, nil) == nil || v.Key() != nil {
		t.Fatal("unretained identity published")
	}
	next := mustPolicy(t, strings.Replace(agentPolicy, "api.example.com", "other.example.com", 1))
	if v.ApplyPolicy(next) == nil || v.Pol().Hash() != mustPolicy(t, agentPolicy).Hash() {
		t.Fatal("unretained live policy published")
	}
}

func TestRuntimeSerializesPolicyAndEnrollmentCheckpoints(t *testing.T) {
	v := &VM{Name: "agent", CID: 3, Policy: mustPolicy(t, agentPolicy)}
	entered, release := make(chan struct{}), make(chan struct{})
	var mu sync.Mutex
	var snapshots [][]byte
	v.ConfigureRuntime(false, false, func(data []byte) error {
		mu.Lock()
		snapshots = append(snapshots, append([]byte(nil), data...))
		n := len(snapshots)
		mu.Unlock()
		if n == 1 {
			close(entered)
			<-release
		}
		return nil
	})
	next := *v.Pol()
	next.Network.Egress = nil
	applied, enrolled := make(chan error, 1), make(chan error, 1)
	go func() { applied <- v.ApplyPolicy(&next) }()
	<-entered
	id := newID(t)
	go func() { enrolled <- v.EnrollIdentity(id.Public, nil) }()
	close(release)
	if err := <-applied; err != nil {
		t.Fatal(err)
	}
	if err := <-enrolled; err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(snapshots) != 2 {
		t.Fatal("lost checkpoint")
	}
	r, _, _, err := RestoreRuntime(runtimeInfo(v), snapshots[1])
	if err != nil || r.Pol().Hash() != next.Hash() || !r.Key().Equal(id.Public) {
		t.Fatalf("concurrent enrollment restored revoked policy or lost pin: %v", err)
	}
}

func TestRuntimeRejectsMalformedAndIncompleteRecoveryState(t *testing.T) {
	v := &VM{Name: "agent", CID: 3, Policy: mustPolicy(t, agentPolicy), Secure: true}
	data := captureRuntime(t, v)
	if err := v.EnrollIdentity(newID(t).Public, nil); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"unknown field", "bad version", "later version", "later policy", "different name", "bad agent key", "bad CA key", "missing AK", "extra JSON"} {
		t.Run(mode, func(t *testing.T) {
			var s runtimeState
			if err := json.Unmarshal(*data, &s); err != nil {
				t.Fatal(err)
			}
			info := runtimeInfo(v)
			switch mode {
			case "bad version":
				s.Version = 1
			case "later version":
				s.Version = 3
			case "later policy":
				s.Policy = json.RawMessage(`{"version":2,"name":null}`)
			case "different name":
				info.Name = "other"
			case "bad agent key":
				s.Key = []byte("short")
			case "bad CA key":
				s.CAKey = []byte("bad")
			case "missing AK":
				info.TPM = helperipc.TPMAttached
			}
			b, _ := json.Marshal(s)
			if mode == "unknown field" {
				b = append([]byte(`{"unexpected":true,`), b[1:]...)
			}
			if mode == "extra JSON" {
				b = append(b, []byte(`{}`)...)
			}
			if _, _, _, err := RestoreRuntime(info, b); err == nil || strictjson.IsNewer(err) != (mode == "unknown field" || mode == "later version" || mode == "later policy") {
				t.Fatalf("unsafe runtime: %v", err)
			}
		})
	}
}

// A VM that checks a key itself has a secret without hosts. Its record can also
// come from an older service, which wrote that as null.
func TestRuntimeRestoresVerifySecret(t *testing.T) {
	doc := strings.Replace(agentPolicy, `"network":{`, `"network":{"secrets":[{"name":"llm","env":"LLAMA_API_KEY","verify":true}],`, 1)
	v := &VM{Name: "agent", CID: 3, Policy: mustPolicy(t, doc)}
	data := *captureRuntime(t, v)
	const now, before = `"env":"LLAMA_API_KEY","verify":true`, `"env":"LLAMA_API_KEY","hosts":null,"header":"","verify":true`
	old := bytes.Replace(data, []byte(now), []byte(before), 1)
	if bytes.Equal(old, data) {
		t.Fatalf("no such rule in %s", data)
	}
	for _, record := range [][]byte{data, old} {
		r, _, _, err := RestoreRuntime(runtimeInfo(v), record)
		if err != nil {
			t.Fatal(err)
		}
		if s := r.Pol().Network.Secrets; len(s) != 1 || !s[0].Verify {
			t.Errorf("%+v", s)
		}
	}
}

func TestRecoveredBudgetsAndRatesNeverGainARefill(t *testing.T) {
	doc := strings.Replace(agentPolicy, `"network":{`, `"network":{"byte_budget":{"upload_mib":1,"per_destination":true},`, 1)
	v := &VM{Name: "agent", CID: 3, Policy: mustPolicy(t, doc)}
	data := captureRuntime(t, v)
	r, _, _, err := RestoreRuntime(runtimeInfo(v), *data)
	if err != nil {
		t.Fatal(err)
	}
	if r.allowRate() || r.allowInspect("example.com", 1) || !r.budgetSpent() || r.charge("host:api.example.com", true, 10) != 0 {
		t.Fatal("restart granted rate burst or unknown byte budget")
	}
	if got := r.charge("host:api.example.com", false, 10); got != 10 {
		t.Fatal("unlimited direction charged", got)
	}
	fixed := time.Date(2026, 11, 15, 12, 30, 0, 0, time.UTC)
	r.recoveredAt = fixed
	p := *r.Pol()
	budget := *p.Network.ByteBudget
	budget.Period = policy.BudgetHour
	p.Network.ByteBudget = &budget
	r.SetPolicy(&p)
	if !r.budgetUncertainAt(fixed.Add(time.Minute)) || r.budgetUncertainAt(fixed.Add(time.Hour)) {
		t.Fatal("hourly uncertainty outlived or bypassed its window")
	}
	budget.Period = policy.BudgetDay
	if !r.budgetUncertainAt(fixed.Add(time.Hour)) || r.budgetUncertainAt(fixed.AddDate(0, 0, 1)) {
		t.Fatal("daily uncertainty outlived or bypassed its UTC day")
	}
	budget.Period = policy.BudgetRun
	if !r.budgetUncertainAt(fixed.AddDate(1, 0, 0)) {
		t.Fatal("run budget silently refilled")
	}
}
