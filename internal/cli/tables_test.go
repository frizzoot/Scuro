package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
	"scuro/internal/term"
)

func TestWriteVMsPipedKeepsScriptFormat(t *testing.T) {
	var b bytes.Buffer
	now := time.Unix(1000, 0)
	writeVMs(&b, []helperipc.VMInfo{{Name: "gpu-llm-server", CID: 5, PID: 99, GPUs: []string{"0000:01:00.0"}, Image: "gpu-llm-server", Started: 1000 - 3725}}, false, now)
	if !strings.HasPrefix(b.String(), "gpu-llm-server ") || !strings.Contains(b.String(), "gpus=0000:01:00.0 image=gpu-llm-server up=1h02m") || strings.Contains(b.String(), "NAME") {
		t.Fatalf("got %q", b.String())
	}
	b.Reset()
	writeVMs(&b, nil, false, now)
	if b.Len() != 0 {
		t.Fatalf("empty list must print nothing, got %q", b.String())
	}
}

func TestParseForwardUnits(t *testing.T) {
	out := "scuro-forward-gpu-llm-server-8080.service loaded active running scuro forward\n" +
		"other.service loaded active running x\n"
	rows := app.ParseForwardUnits(out)
	if len(rows) != 1 || rows[0].Name != "gpu-llm-server" || rows[0].Port != "8080" || rows[0].State != "active/running" {
		t.Fatalf("got %+v", rows)
	}
	var b bytes.Buffer
	writeForwards(&b, rows)
	if !strings.Contains(b.String(), "scuro-forward-gpu-llm-server-8080") {
		t.Fatalf("piped line must contain the unit name: %q", b.String())
	}
}

func TestKeyFileFromExecStart(t *testing.T) {
	s := "{ path=/usr/bin/scuro ; argv[]=/usr/bin/scuro forward a 8080 -listen 127.0.0.1:8080 -key-file /home/u/.config/scuro/forward-a-8080.key ; ignore_errors=no }"
	if got := app.KeyFileFromExecStart(s); got != "/home/u/.config/scuro/forward-a-8080.key" {
		t.Fatalf("got %q", got)
	}
	for _, path := range []string{`/home/a b/k.key`, `"/home/a b/k.key"`} { // an older systemd, and a newer one
		s := "{ path=/usr/bin/scuro ; argv[]=/usr/bin/scuro forward a 8080 -listen 127.0.0.1:8080 -key-file " + path + " -raw ; ignore_errors=no ; pid=0 }"
		if got := app.KeyFileFromExecStart(s); got != "/home/a b/k.key" {
			t.Errorf("%s: got %q", path, got)
		}
	}
	if got := app.KeyFileFromExecStart("{ argv[]=/usr/bin/scuro forward a 8080 }"); got != "" {
		t.Fatalf("no flag must give empty, got %q", got)
	}
}

func TestListenFromExecStart(t *testing.T) {
	s := "{ path=/usr/bin/scuro ; argv[]=/usr/bin/scuro forward a 8080 -listen 127.0.0.1:8080 -key-file /k ; ignore_errors=no }"
	if got := app.ListenFromExecStart(s); got != "127.0.0.1:8080" {
		t.Fatalf("got %q", got)
	}
}

func TestWriteImagesPiped(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "base.json"), []byte("{}"), 0o600)
	var b bytes.Buffer
	writeImages(&b, []helperipc.ImageInfo{{Name: "base", Tier: "native", Release: 4, StoredBytes: 4096}, {Name: "old", Tier: "native"}, {Name: "bad", Error: "not signed"}}, []string{d})
	want := "base tier=native release=4 policy=" + filepath.Join(d, "base.json") + " size=4096\nold tier=native release=- policy=-\nbad tier=- release=- policy=- error=not signed\n"
	if b.String() != want {
		t.Fatalf("got %q want %q", b.String(), want)
	}
}

func TestHealthCells(t *testing.T) {
	v := helperipc.VMInfo{Name: "a", Health: helperipc.HealthOK, Stats: &helperipc.VMStats{
		CPUPercent: 37, MemUsedMiB: 412, MemTotalMiB: 2048, ScratchUsed: 5, ScratchTotal: 100}}
	if got := cpuUse(v) + " " + memUse(v) + " " + memPct(v) + " " + app.DiskUse(v) + " " + app.Health(v); got != "37% 412M/2.0G 20% 5%/- ok" {
		t.Fatalf("got %q", got)
	}
	// An old image reports nothing: dashes, never an error.
	old := helperipc.VMInfo{Name: "b"}
	if got := cpuUse(old) + memUse(old) + memPct(old) + app.DiskUse(old) + app.Health(old); got != "-----" {
		t.Fatalf("got %q", got)
	}
	if !healthOK(old) || healthOK(helperipc.VMInfo{Health: helperipc.HealthNoReply}) {
		t.Fatal("healthOK wrong")
	}
	var b bytes.Buffer
	writeVMs(&b, []helperipc.VMInfo{v, old}, false, time.Unix(1000, 0))
	for _, want := range []string{"health=ok cpu=37% mem=412M/2.0G disk=5%/-", "health=- cpu=- mem=- disk=-"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in %q", want, b.String())
		}
	}
}

func TestSecurityCell(t *testing.T) {
	good := helperipc.VMInfo{Channel: "secure", Scratch: helperipc.ScratchEncrypted, TPM: helperipc.TPMMeasured, EndToEnd: helperipc.EndToEndOn}
	if got := app.SecurityCell(good); got != "No alerts" {
		t.Fatalf("got %q", got)
	}
	bad := good
	bad.Scratch, bad.EndToEnd = helperipc.ScratchPlain, ""
	if got := app.SecurityCell(bad); got != "Scratch:Plain, E2E:Off" {
		t.Fatalf("got %q", got)
	}
	if got := app.SecurityCell(helperipc.VMInfo{}); got != "Channel:Unavailable, TPM:Unavailable, E2E:Off" {
		t.Fatalf("got %q", got)
	}
	// The guest's own network test: isolated is fine, a leak is red.
	good.Stats = &helperipc.VMStats{NetCheck: proto.NetIsolated}
	if got := app.SecurityCell(good); got != "No alerts" {
		t.Fatalf("isolated: got %q", got)
	}
	good.Stats.NetCheck = proto.NetLeak
	if got := app.SecurityCell(good); got != "Net:Open" || app.SecurityStyle(good) != term.AnsiRed {
		t.Fatalf("leak: got %q", got)
	}
}

func TestSecuritySummaryDistinguishesPendingAndDisabled(t *testing.T) {
	v := helperipc.VMInfo{Channel: "waiting", TPM: helperipc.TPMAttached, EndToEnd: helperipc.EndToEndOn}
	if got := app.SecuritySummary(v); got != "Pending" {
		t.Fatalf("pending: %q", got)
	}
	v.ChecksOff = []string{helperipc.CheckRollback}
	if got := app.SecuritySummary(v); got != "Rollback Off" {
		t.Fatalf("disabled check: %q", got)
	}
	v.ChecksOff = append(v.ChecksOff, helperipc.CheckDiskHash)
	if got := app.SecuritySummary(v); got != "2 alerts" {
		t.Fatalf("multiple alerts: %q", got)
	}
	if got := securityLine(io.Discard, v, 50); !strings.Contains(got, "Rollback Off") || !strings.Contains(got, "Disk Hash Off") {
		t.Fatalf("detail lost the disabled checks: %q", got)
	}
}

func TestPrintCols(t *testing.T) {
	var b bytes.Buffer
	term.PrintCols(&b, []term.PsCol{
		{Head: "NAME", Cells: []string{"a", "longer"}, Style: []string{"", ""}},
		{Head: "UP", Cells: []string{"1m", "2h00m"}, Style: []string{"", ""}, Right: true},
	}, nil)
	want := "NAME       UP\n─────────────\na          1m\nlonger  2h00m\n"
	if b.String() != want {
		t.Fatalf("got %q want %q", b.String(), want)
	}
}

func TestInspectColumn(t *testing.T) {
	good := helperipc.VMInfo{Name: "a", Channel: "secure", Scratch: helperipc.ScratchEncrypted, TPM: helperipc.TPMMeasured, EndToEnd: helperipc.EndToEndOn}
	// Inspection on is a fact, not a problem; off (rules refused) is flagged.
	on := good
	on.Inspect = helperipc.InspectBoth
	if got := app.SecurityCell(on); got != "No alerts" {
		t.Errorf("inspect on: %q", got)
	}
	off := good
	off.Inspect = helperipc.InspectOff
	if got := app.SecurityCell(off); got != "Inspect:Off" {
		t.Errorf("inspect off: %q", got)
	}
	var b bytes.Buffer
	on.NetworkBlocks = []string{helperipc.NetworkBlockVM}
	if got := app.SecurityCell(on); got != "Network:Blocked" {
		t.Errorf("blocked network: %q", got)
	}
	writeVMs(&b, []helperipc.VMInfo{on, good}, false, time.Unix(1000, 0))
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	if !strings.HasSuffix(lines[0], "inspect=read-only+swap network=blocked") || !strings.HasSuffix(lines[1], "inspect=-") {
		t.Errorf("piped lines: %q", lines)
	}
}

func TestFitColsDropsLeastImportantFirst(t *testing.T) {
	mk := func(head string, drop int) term.PsCol {
		return term.PsCol{Head: head, Cells: []string{"xxxxxxxx"}, Style: []string{""}, Drop: drop}
	}
	cols := []term.PsCol{mk("NAME", 0), mk("A", 1), mk("B", 2), mk("SEC", 0)}
	names := func(cs []term.PsCol) string {
		var s []string
		for _, c := range cs {
			s = append(s, c.Head)
		}
		return strings.Join(s, ",")
	}
	if got := names(term.FitCols(cols, 200)); got != "NAME,A,B,SEC" {
		t.Errorf("wide: %s", got)
	}
	if got := names(term.FitCols(cols, 0)); got != "NAME,A,B,SEC" { // no limit
		t.Errorf("no limit: %s", got)
	}
	if got := names(term.FitCols(cols, 30)); got != "NAME,B,SEC" {
		t.Errorf("one dropped: %s", got)
	}
	if got := names(term.FitCols(cols, 10)); got != "NAME,SEC" {
		t.Errorf("narrow: %s", got)
	}
}

func TestSecurityLine(t *testing.T) {
	v := helperipc.VMInfo{Channel: "secure", Scratch: helperipc.ScratchEncrypted, TPM: helperipc.TPMMeasured,
		EndToEnd: helperipc.EndToEndOn, Stats: &helperipc.VMStats{NetCheck: proto.NetIsolated}}
	var b bytes.Buffer
	if got, want := securityLine(&b, v, 0), "  Channel Secure   Scratch Encrypted   TPM Measured   E2E On   Net Isolated"; got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	// A narrow window leaves checks off the end, never wraps.
	if got, want := securityLine(&b, v, 40), "  Channel Secure   Scratch Encrypted"; got != want {
		t.Fatalf("narrow: got %q want %q", got, want)
	}
	// Missing evidence and checks that do not apply have different values.
	if got, want := securityLine(&b, helperipc.VMInfo{}, 0), "  Channel Unavailable   Scratch N/A   TPM Unavailable   E2E Off"; got != want {
		t.Fatalf("unknown: got %q want %q", got, want)
	}
	v.Inspect = helperipc.InspectOff
	v.Stats.NetCheck = proto.NetLeak
	got := securityLine(&b, v, 0)
	if !strings.HasSuffix(got, "Net Open   Inspect Off") {
		t.Fatalf("leak: %q", got)
	}
}

func TestPrintColsSecondLine(t *testing.T) {
	var b bytes.Buffer
	term.PrintCols(&b, []term.PsCol{{Head: "NAME", Cells: []string{"a", "b"}, Style: []string{"", ""}}},
		func(r, tw int) string {
			if r == 1 {
				return ""
			}
			return "  sub"
		})
	want := "NAME\n────\na\n  sub\nb\n"
	if b.String() != want {
		t.Fatalf("got %q want %q", b.String(), want)
	}
}

func TestTablePipedIsPlainColumns(t *testing.T) {
	var b bytes.Buffer
	tb := term.NewTable("NAME", "SIZE", "OWNER")
	tb.Add("a", "1", "root")
	tb.Add("longer", "22", "agent")
	tb.Print(&b)
	want := "NAME    SIZE  OWNER\na       1     root\nlonger  22    agent\n"
	if b.String() != want {
		t.Fatalf("got %q want %q", b.String(), want)
	}
	b.Reset()
	term.NewTable("NAME").Print(&b)
	if b.Len() != 0 {
		t.Fatalf("an empty table prints nothing: %q", b.String())
	}
}

// A name or an error in a table comes from elsewhere. It stays on its line.
func TestTablesKeepEachRowOnOneLine(t *testing.T) {
	bad := "a\nb\x1b]0;x\x07\u202e"
	var plain, cols bytes.Buffer
	tb := term.NewTable("NAME", "NOTE")
	tb.Add(bad, bad)
	tb.Print(&plain)
	term.PrintCols(&cols, []term.PsCol{{Head: "NAME", Cells: []string{bad}, Style: []string{""}}}, nil)
	for out, lines := range map[string]int{plain.String(): 2, cols.String(): 3} {
		if strings.Count(out, "\n") != lines || strings.ContainsAny(out, "\x1b\x07\u202e") {
			t.Errorf("got %q", out)
		}
	}
	if tb.Cols[0].Cells[0] == bad {
		t.Error("the cell was not cleaned")
	}
}

type spoof struct{ s string }

func (s spoof) String() string { return s.s }

func TestMessagesCleanEveryKindOfValue(t *testing.T) {
	bad := "x\nError: fake\x1b[2J"
	var out bytes.Buffer
	term.UINote(&out, "%v %s %s %v %d %-3d|%s", spoof{bad}, spoof{bad}, []byte(bad), []string{bad}, 7, 8, time.Second)
	if got := out.String(); strings.Count(got, "\n") != 1 || strings.Contains(got, "\x1b[2J") || !strings.HasSuffix(got, "7 8  |1s\n") {
		t.Errorf("got %q", got)
	}
	out.Reset()
	term.UIRows(&out, [2]string{bad, "v"})
	if strings.Count(out.String(), "\n") != 1 {
		t.Errorf("got %q", out.String())
	}
}
