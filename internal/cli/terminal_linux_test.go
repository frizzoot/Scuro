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
	"time"

	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

// terminalClient is a program that shows a terminal.
type terminalClient struct {
	t    *testing.T
	in   *io.PipeWriter
	out  *json.Decoder
	errs bytes.Buffer
	rc   chan int
	rows []string
	last shownRecord
}

// shownRecord is terminalRecord for a reader.
type shownRecord struct {
	Schema int `json:"schema_version"`
	Record string
	terminalScreen
	Exit    *int
	Message string
}

func openTerminalClient(t *testing.T, args ...string) *terminalClient {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	c := &terminalClient{t: t, in: inW, out: json.NewDecoder(outR), rc: make(chan int, 1)}
	go func() {
		rc := terminalCmd(args, inR, outW, &c.errs)
		inR.Close()
		outW.Close()
		c.rc <- rc
	}()
	t.Cleanup(func() { inW.Close(); outR.Close() })
	return c
}

func (c *terminalClient) ask(lines ...string) {
	c.t.Helper()
	for _, l := range lines {
		if _, err := io.WriteString(c.in, l+"\n"); err != nil {
			c.t.Fatal(err)
		}
	}
}

// until reads records until the screen has this text, or the end.
func (c *terminalClient) until(text string) {
	c.t.Helper()
	for !strings.Contains(strings.Join(c.rows, "\n"), text) {
		if !c.next() {
			c.t.Fatalf("it ended without %q: %q %+v %s", text, c.rows, c.last, c.errs.String())
		}
	}
}

func (c *terminalClient) next() bool {
	c.t.Helper()
	c.last = shownRecord{}
	if err := c.out.Decode(&c.last); err != nil {
		c.t.Fatal(err, c.errs.String())
	}
	if c.last.Record != "screen" {
		return false
	}
	if len(c.rows) != c.last.Rows {
		c.rows = make([]string, c.last.Rows)
	}
	for _, l := range c.last.Lines {
		c.rows[l.Row] = ""
		for _, r := range l.Runs {
			c.rows[l.Row] += r.Text
		}
	}
	return true
}

func (c *terminalClient) status() int {
	c.t.Helper()
	select {
	case rc := <-c.rc:
		return rc
	case <-time.After(10 * time.Second):
		c.t.Fatal("it did not end")
		return 0
	}
}

func TestTerminalThroughTheAgent(t *testing.T) {
	requests := make(chan helperipc.Request, 1)
	type frame struct {
		ch   byte
		data string
	}
	got := make(chan frame, 10)
	refuse := ""
	vaultCLIBackend(t, func(c net.Conn, req helperipc.Request) {
		requests <- req
		proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{Error: refuse}, helperipc.MaxFrame)
		if refuse != "" {
			return
		}
		proto.WriteExecFrame(c, proto.ExecStdout, []byte("\x1b]0;title\x07\x1b[1;31m<$>\x1b[0;48;2;1;2;3m 日\x1b[0m\x1b[6n"))
		in := proto.ExecFrameReader{R: c}
		for {
			ch, data, err := in.ReadFrame()
			if err != nil {
				got <- frame{255, ""}
				return
			}
			got <- frame{ch, string(data)}
			if string(data) == "q" {
				proto.WriteExecFrame(c, proto.ExecStdout, []byte("\r\nbye"))
				proto.WriteExecFrame(c, proto.ExecExit, proto.ExecStatus(7))
				return
			}
		}
	})
	next := func(ch byte, data string) {
		t.Helper()
		select {
		case f := <-got:
			if f != (frame{ch, data}) {
				t.Fatalf("the guest got %d %q, want %d %q", f.ch, f.data, ch, data)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("the guest did not get %q", data)
		}
	}

	c := openTerminalClient(t, "-json", "-instance", "a", "-cols", "20", "-rows", "3", "web")
	if x := (<-requests); x.ExpectedInstance != "a" || x.Exec.Kind != proto.ExecTTY || *x.Exec.Size != (proto.ExecSize{Cols: 20, Rows: 3}) ||
		x.Exec.Argv[0] != "/bin/sh" || strings.Join(x.Exec.Env, " ") != "TERM=xterm-256color COLORTERM=truecolor" {
		t.Fatalf("%+v %+v", x, x.Exec)
	}
	c.until("日")
	want := `[{"text":"<$>","cols":3,"fg":"1","bold":true},{"text":" ","cols":1,"bg":"#010203"},{"text":"日","cols":2,"bg":"#010203"}]`
	if b := new(bytes.Buffer); true {
		enc := json.NewEncoder(b)
		enc.SetEscapeHTML(false)
		enc.Encode(c.last.Lines[0].Runs)
		if strings.TrimSpace(b.String()) != want {
			t.Errorf("got  %s\nwant %s", b, want)
		}
	}
	if c.last.Cursor != (terminalCursor{0, 6, true}) || c.last.Cols != 20 || c.last.Schema != 1 {
		t.Errorf("%+v", c.last)
	}
	next(proto.ExecStdin, "\x1b[1;7R") // the answer of the terminal
	c.ask(`{"size":{"cols":30,"rows":4}}`)
	next(proto.ExecResize, string(proto.ExecSize{Cols: 30, Rows: 4}.Payload()))
	for len(c.rows) != 4 {
		c.next()
	}
	for in, want := range map[string]string{
		`{"text":"ls é\u001b"}`:        "ls é",
		`{"key":"c","ctrl":true}`:      "\x03",
		`{"key":"Enter","alt":true}`:   "\x1b\r",
		`{"paste":"a\nb\u001b[201~c"}`: "a\rb[201~c",
	} {
		c.ask(in)
		next(proto.ExecStdin, want)
	}
	c.ask(`{}`, `{"later":1}`, `{"text":"q"}`)
	next(proto.ExecStdin, "q")
	for c.next() {
	}
	if c.last.Record != "end" || c.last.Exit == nil || *c.last.Exit != 7 || c.rows[1] != "bye" || c.status() != 0 {
		t.Errorf("%+v %q", c.last, c.rows)
	}

	// The program ends with the client, and also after input that is not valid.
	for in, want := range map[string]int{"": 130, "no": 2, `{"text":"` + strings.Repeat("x", maxTerminalInput) + `"}`: 2} {
		c := openTerminalClient(t, "-json", "web", "vim", "-R")
		if x := (<-requests).Exec; strings.Join(x.Argv, " ") != "vim -R" {
			t.Errorf("%+v", x)
		}
		c.until("日")
		if in != "" {
			go io.WriteString(c.in, in+"\n")
		} else {
			c.in.Close()
		}
		go func() {
			for c.out.Decode(new(shownRecord)) == nil {
			}
		}()
		if rc := c.status(); rc != want || (c.errs.Len() > 0) != (want == 2) {
			t.Errorf("status %d, want %d: %s", rc, want, c.errs.String())
		}
		for f := (frame{}); f.ch != 255; {
			f = <-got
		}
	}

	refuse = "exec in web: " + proto.MsgHostExecOff
	var errs bytes.Buffer
	if rc := terminalCmd([]string{"-json", "web"}, strings.NewReader(""), io.Discard, &errs); rc != 1 || !strings.Contains(errs.String(), `"host_exec": true`) {
		t.Errorf("%d %s", rc, errs.String())
	}
	for _, args := range [][]string{{"web"}, {"-json"}, {"-json", "-ssh", "web", "ls"}, {"-json", "-cols", "0", "web"}, {"-json", "-rows", "201", "web"}, {"-json", "-instance", "a b", "web"}} {
		errs.Reset()
		if rc := terminalCmd(args, strings.NewReader(""), io.Discard, &errs); rc != 2 || !strings.Contains(errs.String(), "scuro terminal -json") {
			t.Errorf("%q: %d %s", args, rc, errs.String())
		}
	}
}

func TestTerminalOverSSH(t *testing.T) {
	program := filepath.Join(t.TempDir(), "scuro")
	if err := os.WriteFile(program, []byte("#!/bin/sh\necho \"$* $TERM $SCURO_EMBEDDED_TERMINAL\"; stty size; read a; echo \"got $a\"; read b\nexit 4\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	defer func(old func() (string, error)) { osExecutable = old }(osExecutable)
	osExecutable = func() (string, error) { return program, nil }
	vaultCLIBackend(t, func(net.Conn, helperipc.Request) {})

	c := openTerminalClient(t, "-json", "-ssh", "-instance", "a", "web")
	c.until("24 80")
	if c.rows[0] != "ssh -instance a @web xterm-256color 1" {
		t.Errorf("%q", c.rows[0])
	}
	c.ask(`{"text":"x y"}`, `{"key":"Enter"}`)
	c.until("got x y")
	c.ask(`{"key":"Enter"}`)
	for c.next() {
	}
	if c.last.Exit == nil || *c.last.Exit != 4 || c.status() != 0 {
		t.Errorf("%+v", c.last)
	}

	// The login ends with the client.
	c = openTerminalClient(t, "-json", "-ssh", "web")
	c.until("24 80")
	c.in.Close()
	if start := time.Now(); c.status() != 130 || time.Since(start) > time.Second {
		t.Error("the login took", time.Since(start), "to end")
	}
}
