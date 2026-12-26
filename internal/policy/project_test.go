package policy

import (
	"strings"
	"testing"
)

func TestProjectValidation(t *testing.T) {
	const members = `"members":[{"name":"web"},{"name":"db","file":"dir/db.json"}]`
	const route = `{"from":"web","to":"db","port":5432}`
	const prefix = `{"version":1,` + members
	const valid = prefix + `,"routes":[` + route + `,{"from":"backup","to":"db","port":5432},{"from":"web","to":"gpu.lab","port":9000},{"from":"lab/agent","to":"web","port":8080}],"host_exec":["db"]}`
	for _, s := range []string{`{"version":1,"members":[]}`, `{"version":1,"members":[],"routes":[],"host_exec":[]}`, prefix + "}", valid} {
		if _, err := ParseProject([]byte(s)); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	for _, s := range []string{
		`{}`, `{"version":1}`, `{"version":2,"members":[]}`, valid + "{}", strings.Repeat(" ", MaxSize) + valid,
		prefix + `,"version":1}`, prefix + `,"extra":1}`, prefix + `,"host_exec":["db","db"]}`, prefix + `,"host_exec":["other"]}`,
		prefix + `,"routes":[` + route + `,` + route + `]}`,
		prefix + `,"routes":[{"from":"backup","to":"cache","port":1}]}`,
		prefix + `,"routes":[{"from":"host","to":"db","port":1}]}`,
		prefix + `,"routes":[{"from":"bad name","to":"db","port":1}]}`,
		strings.Replace(valid, "version", "Version", 1), strings.Replace(valid, "5432", "0", 1),
		strings.Replace(valid, "5432", "65536", 1), strings.Replace(valid, "5432", `"5432"`, 1),
		strings.Replace(valid, `"to":"db"`, `"to":"web"`, 1),
		strings.Replace(valid, `{"name":"db"`, `{"name":"web"`, 1),
		strings.Replace(valid, `{"name":"web"}`, `{"name":"host"}`, 1),
	} {
		if _, err := ParseProject([]byte(s)); err == nil {
			t.Errorf("accepted %.180s", s)
		}
	}
	for _, path := range []string{".", "/db.json", "dir/../db.json", "../outside", "scuro.json", `bad\nname`, `dir\\bad`} {
		if _, err := ParseProject([]byte(strings.Replace(valid, "dir/db.json", path, 1))); err == nil {
			t.Errorf("accepted %q", path)
		}
	}
	p, err := ParseProject([]byte(prefix + "}"))
	if err != nil || p.Routes == nil || p.HostExec == nil {
		t.Fatalf("omitted lists must read as empty: %+v %v", p, err)
	}
}
