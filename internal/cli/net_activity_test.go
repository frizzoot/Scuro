package cli

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	"scuro/internal/helperipc"
	"scuro/internal/router"
)

func TestPrintNetActivity(t *testing.T) {
	var b bytes.Buffer
	a := exampleActivity()
	a.Entries = append(a.Entries, helperipc.NetActivityRow{Host: "bad\x1b[2J", Port: 1, Kind: "later", Code: "new_code", Count: 1})
	printNetActivity(&b, a, a.Since)
	got := b.String()
	for _, want := range []string{"files.example.org:443", "Refused: No rule for this destination", "Opened", "Invalid name, port 443",
		"Too many open streams", "Failed: new_code", "removed 1 older row.\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "\x1b[2J") {
		t.Error("the text of the guest reaches the terminal")
	}
	b.Reset()
	printNetActivity(&b, &helperipc.NetActivity{Since: a.Since, Events: helperipc.NetActivityEvents{RateLimited: 7}}, a.Since.Add(48*time.Hour))
	if got := b.String(); !strings.HasPrefix(got, "No connection to a site observed since "+a.Since.Local().Format("2006-01-02")) || !strings.Contains(got, "7") {
		t.Error(got)
	}
}

// The guide lists every code with its text.
func TestActivityCodesAreInTheGuide(t *testing.T) {
	doc, err := os.ReadFile("../../docs/running-vms.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range router.SiteCauses() {
		if !strings.Contains(string(doc), "| `"+string(c.Kind())+"` | `"+string(c)+"` | "+c.Text()) {
			t.Errorf("no row for %s, %s: %s", c.Kind(), c, c.Text())
		}
	}
}

func TestNetActivityFromOldService(t *testing.T) {
	for _, msg := range []string{`daemon: unknown op "net-activity"`, "unexpected control fields"} {
		scriptedDaemonLists(t, func(helperipc.Request) helperipc.Response { return helperipc.Response{Error: msg} }, true)
		var out, errOut bytes.Buffer
		if rc := run([]string{"net", "activity", "-json", "@web"}, &out, &errOut); rc != 1 || !strings.Contains(out.String(), `"supported": false`) || !strings.Contains(errOut.String(), "older than this command") {
			t.Errorf("status %d\n%s%s", rc, &out, &errOut)
		}
	}
}
