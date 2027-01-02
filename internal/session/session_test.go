package session

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The test program stands in for scuro. Without a command of it, it is a test, or
// one of the processes of a fuzz test.
func TestMain(m *testing.M) {
	args := os.Args[1:]
	if os.Getenv("SESSION_TEST") == "" || len(args) > 0 && strings.HasPrefix(args[0], "-test.") {
		os.Setenv("SESSION_TEST", "1")
		os.Exit(m.Run())
	}
	switch args[0] {
	case "say":
		fmt.Print(args[1])
		fmt.Fprint(os.Stderr, args[2])
		os.Exit(3)
	case "cat":
		b, _ := os.ReadFile(args[1])
		os.Stdout.Write(b)
	case "bytes":
		os.Stdout.Write(everyByte())
	case "read": // to the end of its standard input
		b, _ := io.ReadAll(os.Stdin)
		fmt.Printf("end after %d", len(b))
	case "stay": // it does not end when it is asked to
		signal.Ignore(syscall.SIGTERM)
		fmt.Print("here")
		time.Sleep(time.Minute)
	case "sleep":
		fmt.Print("asleep")
		time.Sleep(time.Minute)
	case "write": // after its standard input ended, as a change that takes time
		io.Copy(io.Discard, os.Stdin)
		time.Sleep(300 * time.Millisecond)
		fmt.Print("written")
		os.WriteFile(args[1], nil, 0o600)
	}
	os.Exit(0)
}

func everyByte() []byte {
	b := make([]byte, 100<<10)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

type client struct {
	t *testing.T
	// folder is the place for the files, and stop ends the context of the session.
	folder string
	places Places
	stop   context.CancelFunc
	in     *io.PipeWriter
	out    chan Record
	hang   func()
	done   chan error
}

func connect(t *testing.T, program string) *client {
	t.Helper()
	folder := t.TempDir()
	return connectAt(t, program, Places{Files: folder, Folders: folder})
}

func connectAt(t *testing.T, program string, places Places) *client {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, stop := context.WithCancel(t.Context())
	c := &client{t: t, folder: places.Files, places: places, stop: stop, in: inW, out: make(chan Record, 64), hang: func() { inW.Close(); outR.Close() }, done: make(chan error, 1)}
	go func() {
		err := Serve(ctx, program, "ann", 1000, c.places, inR, outW)
		inR.Close()
		outW.Close()
		c.done <- err
	}()
	// A session does not read while it writes, so something has to read all the time.
	go func() {
		defer close(c.out)
		for lines := json.NewDecoder(outR); ; {
			var r Record
			if lines.Decode(&r) != nil {
				return
			}
			c.out <- r
		}
	}()
	if r := c.next(); r.Schema != 1 || r.Kind != Ready || r.User != "ann" || r.UID == nil || *r.UID != 1000 {
		t.Fatalf("%+v", r)
	}
	return c
}

func (c *client) ask(q Request) {
	c.t.Helper()
	b, _ := json.Marshal(q)
	if _, err := c.in.Write(append(b, '\n')); err != nil {
		c.t.Fatal(err)
	}
}

func (c *client) next() Record {
	c.t.Helper()
	r, more := <-c.out
	if !more {
		c.t.Fatal("the session ended")
	}
	return r
}

type reply struct {
	stdout, stderr string
	exit           int
	problem        string
}

// ends collects the output until this many commands ended.
func (c *client) ends(n int) map[int64]*reply {
	c.t.Helper()
	all := map[int64]*reply{}
	for n > 0 {
		r := c.next()
		if all[r.ID] == nil {
			all[r.ID] = &reply{}
		}
		a := all[r.ID]
		a.stdout += string(r.Stdout)
		a.stderr += string(r.Stderr)
		if r.Kind == End {
			n--
			a.problem = r.Error
			if r.Exit != nil {
				a.exit = *r.Exit
			}
		}
	}
	return all
}

func (c *client) end(want error) {
	c.t.Helper()
	c.in.Close()
	go func() {
		for range c.out {
		}
	}()
	if err := <-c.done; !errors.Is(err, want) {
		c.t.Fatal(err)
	}
}

func self(t *testing.T) string {
	t.Helper()
	at, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return at
}

func TestCommands(t *testing.T) {
	c := connect(t, self(t))
	hard := "a 'b' \"c\" $HOME `id` \\ ; & | é\n"
	c.ask(Request{ID: 1, Run: []string{"say", hard, "no\n"}})
	c.ask(Request{ID: 2, Run: []string{"bytes"}})
	c.ask(Request{ID: 3, Run: []string{"read"}})
	got := c.ends(3)
	if r := got[1]; r.stdout != hard || r.stderr != "no\n" || r.exit != 3 || r.problem != "" {
		t.Errorf("%+v", r)
	}
	if got[2].stdout != string(everyByte()) || got[2].exit != 0 {
		t.Error("the output changed on the way")
	}
	if got[3].stdout != "end after 0" {
		t.Errorf("%+v", got[3])
	}
	c.ask(Request{ID: 1, Run: []string{"say", "again", ""}}) // the ID is free again
	if got := c.ends(1)[1]; got.stdout != "again" {
		t.Errorf("%+v", got)
	}
	c.end(nil)
}

func TestCloseAndKill(t *testing.T) {
	c := connect(t, self(t))
	c.ask(Request{ID: 1, Run: []string{"read"}, Input: true})
	c.ask(Request{ID: 2, Run: []string{"sleep"}})
	if r := c.next(); r.ID != 2 || string(r.Stdout) != "asleep" {
		t.Fatalf("%+v", r)
	}
	c.ask(Request{ID: 1, Close: true})
	if got := c.ends(1)[1]; got == nil || got.stdout != "end after 0" {
		t.Errorf("%+v", got)
	}
	c.ask(Request{ID: 1, Close: true}) // it has ended
	c.ask(Request{ID: 7, Kill: true})  // it never ran
	c.ask(Request{ID: 2, Kill: true})
	if got := c.ends(1)[2]; got == nil || got.exit != -1 {
		t.Errorf("%+v", got)
	}
	c.end(nil)
}

func TestFiles(t *testing.T) {
	c := connect(t, self(t))
	at := map[int64]string{}
	for id, text := range map[int64]string{1: "one", 2: string(everyByte())} {
		c.ask(Request{ID: id, File: &File{"my policy.json", []byte(text)}})
		r := c.next()
		if r.Kind != Stored || r.ID != id || filepath.Base(r.Path) != "my policy.json" || !strings.HasPrefix(r.Path, c.folder+"/") {
			t.Fatalf("%+v", r)
		}
		at[id] = r.Path
		for path, want := range map[string]os.FileMode{r.Path: 0o600, filepath.Dir(r.Path): 0o700} {
			if info, err := os.Stat(path); err != nil || info.Mode().Perm() != want {
				t.Errorf("%s: %v %v", path, info.Mode(), err)
			}
		}
		c.ask(Request{ID: 9, Run: []string{"cat", r.Path}})
		if got := c.ends(1)[9]; got.stdout != text {
			t.Errorf("%d bytes", len(got.stdout))
		}
	}
	c.ask(Request{ID: 1, Close: true})
	c.ends(1)
	if _, err := os.Stat(at[1]); !os.IsNotExist(err) {
		t.Error("the file is still there", err)
	}
	if _, err := os.Stat(at[2]); err != nil {
		t.Error(err)
	}
	for _, name := range []string{"", ".", "..", "../a", "a/b", "/a", ".ssh", "a\nb"} {
		c.ask(Request{ID: 1, File: &File{Name: name}})
		if got := c.ends(1)[1]; !strings.Contains(got.problem, "name of the file") {
			t.Errorf("%q: %+v", name, got)
		}
	}
	c.ask(Request{ID: 3, Folder: true})
	r := c.next()
	if left, err := os.ReadDir(r.Path); r.Kind != Stored || r.ID != 3 || err != nil || len(left) != 0 {
		t.Fatalf("%+v %v", r, err)
	}
	if err := os.MkdirAll(filepath.Join(r.Path, "a/b"), 0o700); err != nil {
		t.Fatal(err)
	}
	c.stop() // a signal
	if err := <-c.done; err != nil {
		t.Error(err)
	}
	if left, _ := os.ReadDir(c.folder); len(left) != 0 {
		t.Error("files stay:", left)
	}
}

// A file with Keep is there after the session, for a command of another login, and
// that command deletes it.
func TestKeptFiles(t *testing.T) {
	at := Places{Files: t.TempDir(), Folders: t.TempDir(), Kept: filepath.Join(t.TempDir(), "state", "session")}
	c := connectAt(t, self(t), at)
	keep := func(id int64) Record {
		t.Helper()
		c.ask(Request{ID: id, Keep: true, File: &File{"spec.json", []byte("one")}})
		return c.next()
	}
	first, second := keep(1), keep(2)
	for _, r := range []Record{first, second} {
		if text, err := os.ReadFile(r.Path); r.Kind != Stored || string(text) != "one" || err != nil {
			t.Fatalf("%+v %q %v", r, text, err)
		}
		for path, want := range map[string]os.FileMode{r.Path: 0o600, filepath.Dir(r.Path): 0o700, at.Kept: 0o700} {
			if info, err := os.Stat(path); err != nil || info.Mode().Perm() != want {
				t.Errorf("%s: %v %v", path, info, err)
			}
		}
	}
	// The client can take one back while it is connected.
	c.ask(Request{ID: 2, Close: true})
	if c.ends(1); exists(second.Path) {
		t.Error("the file is still there")
	}
	// Files that were read do not count. Neither do they use the files of the session.
	for id := range int64(3 * maxOpen) {
		r := keep(100 + id)
		if r.Kind != Stored {
			t.Fatalf("%d: %+v", id, r)
		}
		Done(at.Kept, r.Path)
		if exists(filepath.Dir(r.Path)) {
			t.Fatal("the command did not delete its file")
		}
	}
	c.ask(Request{ID: 3, File: &File{"policy.json", nil}})
	if r := c.next(); r.Kind != Stored {
		t.Errorf("%+v", r)
	}
	c.end(nil)
	if !exists(first.Path) {
		t.Fatal("the file is gone with the session")
	}

	// A file that no command took goes away after a day, and until then they are limited.
	c = connectAt(t, self(t), at)
	for id := range int64(maxOpen - 1) {
		if r := keep(1 + id); r.Kind != Stored {
			t.Fatalf("%d: %+v", id, r)
		}
	}
	if r := keep(99); r.Kind != End || !strings.Contains(r.Error, "More than 32 files wait") {
		t.Errorf("%+v", r)
	}
	old := time.Now().Add(-keptFor - time.Minute)
	if err := os.Chtimes(filepath.Dir(first.Path), old, old); err != nil {
		t.Fatal(err)
	}
	if r := keep(99); r.Kind != Stored || exists(first.Path) {
		t.Errorf("%+v", r)
	}
	c.end(nil)
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// Done deletes nothing else.
func TestDoneWithAnotherFile(t *testing.T) {
	kept := filepath.Join(t.TempDir(), "session")
	for _, file := range []string{"spec.json", "other/spec.json", "file-1/deeper/spec.json", "../file-1/spec.json"} {
		path := filepath.Join(kept, file)
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o700), os.WriteFile(path, nil, 0o600)); err != nil {
			t.Fatal(err)
		}
		if Done(kept, path); !exists(path) {
			t.Errorf("%s is gone", file)
		}
		if Done("", path); !exists(path) {
			t.Errorf("%s is gone without a directory", file)
		}
	}
	Done(kept, "")
	if Done(kept, kept); !exists(kept) {
		t.Error("the directory is gone")
	}
}

// A command that changes something finishes without the client. One that only
// reads does not go on.
func TestClientGone(t *testing.T) {
	old := stopWait
	stopWait = 50 * time.Millisecond
	defer func() { stopWait = old }()
	for _, half := range []bool{false, true} { // the client still reads
		at := filepath.Join(t.TempDir(), "file")
		c := connect(t, self(t))
		c.ask(Request{ID: 1, Run: []string{"write", at}, Input: true, Keep: true})
		c.ask(Request{ID: 2, Run: []string{"sleep"}})
		if r := c.next(); r.ID != 2 {
			t.Fatalf("%+v", r)
		}
		if half {
			c.in.Close()
			if got := c.ends(2); got[1].stdout != "written" || got[2].exit != -1 {
				t.Errorf("%+v %+v", got[1], got[2])
			}
		} else {
			c.hang()
		}
		if err := <-c.done; err != nil {
			t.Error(err)
		}
		if _, err := os.Stat(at); err != nil {
			t.Error("the change did not finish:", err)
		}
	}
}

// A command that reads is asked to end at once. One that does not do it has a limit.
func TestClientGoneEndsReads(t *testing.T) {
	old := stopWait
	defer func() { stopWait = old }()
	for run, wait := range map[string]time.Duration{"sleep": time.Minute, "stay": 200 * time.Millisecond} {
		stopWait = wait
		c := connect(t, self(t))
		c.ask(Request{ID: 1, Run: []string{run}})
		c.next()
		c.hang()
		select {
		case err := <-c.done:
			if err != nil {
				t.Error(run, err)
			}
		case <-time.After(20 * time.Second):
			t.Fatal(run, "goes on")
		}
	}
}

// The end of a session and a request that deletes a directory can come together.
func TestEndDuringClose(t *testing.T) {
	for range 20 {
		c := connect(t, self(t))
		const all = 20
		for id := range int64(all) {
			c.ask(Request{ID: id + 1, Folder: true})
			c.next()
		}
		go func() {
			for id := range int64(all) {
				fmt.Fprintf(c.in, "{\"id\":%d,\"close\":true}\n", id+1)
			}
		}()
		c.next()
		c.stop()
		if err := <-c.done; err != nil {
			t.Fatal(err)
		}
		if left, err := os.ReadDir(c.folder); err != nil || len(left) != 0 {
			t.Fatalf("left: %v, %v", left, err)
		}
	}
}

func TestRefused(t *testing.T) {
	c := connect(t, self(t))
	c.ask(Request{ID: 1, Run: []string{"session", "-json"}})
	if got := c.ends(1)[1]; !strings.Contains(got.problem, "another session") {
		t.Errorf("%+v", got)
	}
	for i := range int64(maxOpen) {
		c.ask(Request{ID: i + 1, Run: []string{"read"}, Input: true})
	}
	c.ask(Request{ID: 99, Run: []string{"read"}})
	if got := c.ends(1)[99]; got == nil || !strings.Contains(got.problem, "More than 32") {
		t.Errorf("%+v", got)
	}
	c.end(nil)

	c = connect(t, filepath.Join(t.TempDir(), "none"))
	c.ask(Request{ID: 1, Run: []string{"ps"}})
	if got := c.ends(1)[1]; !strings.Contains(got.problem, "no such file") {
		t.Errorf("%+v", got)
	}
	c.end(nil)
}

func TestBadRequests(t *testing.T) {
	for name, text := range map[string]string{
		"no JSON":      "ps\n",
		"no ID":        `{"run":["say","",""]}` + "\n",
		"ID in use":    `{"id":1,"run":["read"],"input":true}` + "\n" + `{"id":1,"run":["read"]}` + "\n",
		"ID of a file": `{"id":1,"file":{"name":"a","data":"YQ=="}}` + "\n" + `{"id":1,"run":["read"]}` + "\n",
		"both":         `{"id":1,"run":["read"],"file":{"name":"a","data":"YQ=="}}` + "\n",
		"two kinds":    `{"id":1,"folder":true,"file":{"name":"a","data":"YQ=="}}` + "\n",
		"too long":     `{"id":1,"run":["` + strings.Repeat("a", maxRequest) + `"]}` + "\n",
	} {
		c := connect(t, self(t))
		go io.Copy(c.in, bytes.NewReader([]byte(text)))
		go func() {
			for range c.out {
			}
		}()
		select {
		case err := <-c.done:
			if !errors.Is(err, ErrProtocol) {
				t.Errorf("%s: %v", name, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: the session goes on", name)
		}
	}
}

// Input comes in parts. A command that does not read it delays no other one.
func TestInput(t *testing.T) {
	c := connect(t, self(t))
	c.ask(Request{ID: 1, Run: []string{"sleep"}, Input: true})
	if r := c.next(); r.ID != 1 || string(r.Stdout) != "asleep" {
		t.Fatalf("%+v", r)
	}
	c.ask(Request{ID: 1, Data: make([]byte, 1<<20)})
	c.ask(Request{ID: 2, Run: []string{"read"}, Input: true})
	c.ask(Request{ID: 2, Data: []byte("ab")})
	c.ask(Request{ID: 2, Data: make([]byte, 1<<20)})
	c.ask(Request{ID: 2, Close: true})
	c.ask(Request{ID: 2, Data: []byte("late")})
	if a := c.ends(1)[2]; a == nil || a.stdout != "end after 1048578" {
		t.Fatalf("%+v", a)
	}
	// Too much waits for the first one, so the session ends it.
	for range 5 {
		c.ask(Request{ID: 1, Data: make([]byte, 1<<20)})
	}
	if a := c.ends(1)[1]; a == nil || a.exit != -1 {
		t.Fatalf("%+v", a)
	}
	c.end(nil)
}
