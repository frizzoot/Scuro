package helperipc

import (
	"bytes"
	"strings"
	"testing"

	"scuro/internal/olddata"
	"scuro/internal/proto"
)

// The hook of a new package asks the daemon that still runs, and this is the
// old one. It refuses a question with a field that it does not know, so the
// question must stay the same to the byte, and this version must read its answers.
func TestUpgradeCheckWithOldDaemon(t *testing.T) {
	olddata.Each(t, func(t *testing.T, old olddata.Release) {
		var b bytes.Buffer
		if err := proto.WriteMax(&b, TypeRequest, Request{Op: OpUpgradeCheck}, MaxFrame); err != nil {
			t.Fatal(err)
		}
		if want := old.File(t, "messages/upgrade-check.request"); !bytes.Equal(b.Bytes(), want) {
			t.Errorf("the question is %q, and %s takes %q", b.Bytes(), old, want)
		}
		for file, want := range map[string]string{"upgrade-check.ready": "", "upgrade-check.running": "VMs are running or paused"} {
			var r Response
			if err := proto.ReadMax(bytes.NewReader(old.File(t, "messages/"+file)), TypeResponse, &r, MaxFrame); err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(r.Error, want) || (want == "") != (r.Error == "") {
				t.Errorf("%s says %q", file, r.Error)
			}
		}
	})
}
