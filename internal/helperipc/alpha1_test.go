package helperipc

import (
	"bytes"
	"strings"
	"testing"

	"scuro/internal/alpha1test"
	"scuro/internal/proto"
)

// The hook of a new package asks the daemon that still runs, and this is the
// old one. It refuses a question with a field that it does not know, so the
// question must stay the same to the byte, and this version must read its answers.
func TestUpgradeCheckWithAlpha1(t *testing.T) {
	var b bytes.Buffer
	if err := proto.WriteMax(&b, TypeRequest, Request{Op: OpUpgradeCheck}, MaxFrame); err != nil {
		t.Fatal(err)
	}
	if want := alpha1test.File(t, "messages/upgrade-check.request"); !bytes.Equal(b.Bytes(), want) {
		t.Errorf("the question is %q, and alpha 1 takes %q", b.Bytes(), want)
	}
	for file, want := range map[string]string{"upgrade-check.ready": "", "upgrade-check.running": "VMs are running or paused"} {
		var r Response
		if err := proto.ReadMax(bytes.NewReader(alpha1test.File(t, "messages/"+file)), TypeResponse, &r, MaxFrame); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(r.Error, want) || (want == "") != (r.Error == "") {
			t.Errorf("%s says %q", file, r.Error)
		}
	}
}
