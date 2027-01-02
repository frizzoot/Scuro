package session

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Whatever the client sends, its files stay in their directories and go away with
// the session, and each answer is one valid record.
func FuzzServe(f *testing.F) {
	f.Add([]byte(`{"id":1,"file":{"name":"a.json","data":"e30="}}` + "\n" + `{"id":2,"run":["ps","-json"]}` + "\n" + `{"id":1,"close":true}` + "\n"))
	f.Add([]byte(`{"id":1,"run":["cp"],"input":true}` + "\n" + `{"id":1,"data":"YQ=="}` + "\n" + `{"id":1,"close":true}` + "\n" + `{"id":1,"kill":true}`))
	f.Add([]byte(`{"id":1,"file":{"name":"../a"}}` + "\n" + `{"id":2,"file":{"name":"/etc/x","data":""},"keep":true}` + "\n" + `{"id":3,"file":{"name":""}}` + "\n"))
	f.Add([]byte(`{"id":3,"folder":true}` + "\n" + `{"id":3,"folder":true}` + "\n"))
	f.Add([]byte(`{"id":4,"file":{"name":"kept"},"keep":true}` + "\n" + `{"id":4,"close":true}` + "\n" + `{"id":4,"run":["session"]}`))
	wait := stopWait
	stopWait = 10 * time.Millisecond
	f.Cleanup(func() { stopWait = wait })
	f.Fuzz(func(t *testing.T, in []byte) {
		if len(in) > 8<<10 || bytes.Count(in, []byte("run")) > 4 {
			t.Skip()
		}
		parent := t.TempDir()
		at := func(name string) string {
			folder := filepath.Join(parent, name)
			if err := os.Mkdir(folder, 0o700); err != nil {
				t.Fatal(err)
			}
			return folder
		}
		places := Places{Files: at("files"), Folders: at("folders"), Kept: at("kept")}
		var out bytes.Buffer
		if err := Serve(t.Context(), "/bin/true", "ann", 1000, places, bytes.NewReader(in), &out); err != nil && !errors.Is(err, ErrProtocol) {
			t.Fatal(err)
		}
		for answers, n := json.NewDecoder(&out), 0; ; n++ {
			var r Record
			err := answers.Decode(&r)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil || r.Schema != Schema || (n == 0) != (r.Kind == Ready) || n > 0 && r.ID <= 0 {
				t.Fatalf("record %d: %+v, %v", n, r, err)
			}
			if r.Kind == Stored && !strings.HasPrefix(r.Path, parent+"/") {
				t.Fatalf("stored in %s", r.Path)
			}
		}
		for name, most := range map[string]int{"": 3, "files": 0, "folders": 0, "kept": maxOpen} {
			if left, err := os.ReadDir(filepath.Join(parent, name)); err != nil || len(left) > most {
				t.Fatalf("%q has %v (%v)", name, left, err)
			}
		}
	})
}
