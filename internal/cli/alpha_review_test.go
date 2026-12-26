package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"
)

func TestAlphaReviewSSHDeadlineBeforeDelivery(t *testing.T) {
	newFakeVMs(t)
	noInterrupts(t)
	t.Setenv("HOME", t.TempDir())
	oldRun, oldWait := selfRun, sshWait
	t.Cleanup(func() { selfRun, sshWait = oldRun, oldWait })
	sshWait = func(string, string, int, time.Duration, io.Writer, string) bool { return true }
	calls := 0
	selfRun = func(ctx context.Context, args []string, i io.Reader, o, e io.Writer) (int, error) {
		calls++
		if calls == 1 {
			<-ctx.Done()
			return 124, nil
		}
		return 255, nil // no exit record
	}
	ssh := strings.Replace(workPolicy, `"host_exec":true`, `"listen":[{"port":22,"from":["host"]}]`, 1)
	var out, errb bytes.Buffer
	rc := tryCmd([]string{"-t", "1", "-json", "-image", "work", trialPolicy(t, ssh), "--", "task"}, strings.NewReader(""), &out, &errb)
	var got map[string]any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("%v: %s", err, errb.String())
	}
	if rc == 0 || got["ran"] != false || got["exit_code"] != nil || got["timed_out"] != true || got["unconfirmed"] != true {
		t.Fatalf("deadline before command delivery: rc=%d result=%v", rc, got)
	}
}
