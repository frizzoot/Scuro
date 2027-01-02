package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"maps"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/buildinfo"
	"scuro/internal/credential"
	"scuro/internal/daemon"
	"scuro/internal/doctor"
	"scuro/internal/firewall"
	"scuro/internal/fit"
	"scuro/internal/helperipc"
	"scuro/internal/imagebuild"
	"scuro/internal/peer"
	"scuro/internal/policy"
	"scuro/internal/proto"
	"scuro/internal/tpm"
	"scuro/internal/upgrade"
	"scuro/internal/vaultbackup"
)

// testdata/json has one example of each JSON reply that Scuro Desktop reads.
// Desktop has a copy of the files and reads them in its own tests. Someone can
// use an older Desktop with this Scuro, so a name in an example is never
// removed or renamed, and its type never changes. New names are fine.
//
// After a change that adds a name, write the files again:
//
//	go test ./internal/cli -run TestJSONExamples -update
//
// This refuses to remove a name or change a type.
var updateExamples = flag.Bool("update", false, "write testdata/json again")

// jsonExample is one file.
type jsonExample struct {
	Command []string        `json:"command"`
	Status  int             `json:"status"`
	Output  json.RawMessage `json:"output,omitempty"` // absent: standard output stays empty
	// Lines takes the place of Output for a command that writes one object in
	// each line.
	Lines  []json.RawMessage `json:"lines,omitempty"`
	Errors string            `json:"errors,omitempty"` // standard error, for people
}

// names has everything that the command writes, as one value.
func (e jsonExample) names(t *testing.T) json.RawMessage {
	t.Helper()
	if e.Lines == nil {
		return e.Output
	}
	b, err := json.Marshal(e.Lines)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const (
	exampleHome    = "/home/user"
	exampleTime    = 1767225600 // 2026-01-01 00:00:00 UTC
	webInstance    = "WEBRUNAAAAAAAAAAAAAAAAAAAA"
	webDefinition  = "WEBAAAAAAAAAAAAAAAAAAAAAAA"
	dbDefinition   = "DBAAAAAAAAAAAAAAAAAAAAAAAA"
	dbLastInstance = "DBRUNAAAAAAAAAAAAAAAAAAAAA"
	diskInstance   = "DISKRUNAAAAAAAAAAAAAAAAAAA"
)

// idOf is a made-up ID, in the form of rand.Text.
func idOf(name string) string { return (name + strings.Repeat("A", 26))[:26] }

// hexOf is a made-up SHA-256 value.
func hexOf(digit string) string { return strings.Repeat(digit, 64) }

func ptr[T any](v T) *T { return &v }

func TestJSONExamples(t *testing.T) {
	x := &examples{seen: map[reflect.Type][]bool{}, files: map[string]bool{}}
	t.Run("lists", x.lists)
	t.Run("host", x.host)
	t.Run("changes", x.changes)
	t.Run("vault backup", x.vaultBackup)
	t.Run("policies", x.policies)
	t.Run("projects", x.projects)
	if t.Failed() {
		return
	}
	x.checkSeen(t)
	x.checkFiles(t)
}

type examples struct {
	seen  map[reflect.Type][]bool // the fields that an example sets
	files map[string]bool
}

// web runs and db is saved and stopped. Together with old and disk, which are
// rare, they set every field of a VM.
func (x *examples) vms() []helperipc.VMInfo {
	uid := 1000
	agent := exampleBuild("a")
	return []helperipc.VMInfo{{
		Name: "web", Label: "Web server", Definition: webDefinition, Instance: webInstance, OwnerUID: &uid, Owner: "user",
		CID: 1001, PID: 4242, Image: "debian", Release: 3, Started: exampleTime - 3600, HostPorts: []int{22, 8080},
		Kernel: "6.18.15-scuro-cpu", Manifest: "sha256:" + hexOf("a"), KernelSHA256: hexOf("b"), VaultID: idOf("WEBVAULT"),
		State: helperipc.StateRunning, Health: helperipc.HealthOK, ExecState: "ready",
		Channel: "secure", ChannelKeyExchange: "X25519MLKEM768", Scratch: "encrypted", TPM: helperipc.TPMMeasured, EndToEnd: helperipc.EndToEndOn,
		Inspect: helperipc.InspectBoth, ChecksOff: []string{helperipc.CheckDiskHash, helperipc.CheckRollback},
		Stats: &helperipc.VMStats{ExecReady: ptr(true), AgentBuild: &agent, CPUPercent: 12, MemUsedMiB: 300, MemTotalMiB: 1024,
			ScratchUsed: 10, ScratchTotal: 1024, VaultUsed: 200, VaultTotal: 2048, NetCheck: "isolated"},
		Spec: &helperipc.VMSpec{VCPUs: 2, MemoryMiB: 1024, ScratchMiB: 1024, VaultMiB: 2048, Egress: 2, Routes: 1},
	}, {
		Name: "db", Label: "db", Definition: dbDefinition, LastInstance: dbLastInstance, OwnerUID: &uid, Owner: "user",
		Image: "debian", State: helperipc.StateStopped, Spec: &helperipc.VMSpec{VCPUs: 1, MemoryMiB: 512},
	}, {
		Name: "disk", Label: "disk", Definition: idOf("DISK"), Instance: diskInstance,
		OwnerUID: &uid, Owner: "user", CID: 1002, PID: 4343, Image: "imported", Started: exampleTime - 60, NoAgent: true, Console: true, ExecState: "paused",
		State: helperipc.StatePaused, Spec: &helperipc.VMSpec{VCPUs: 1, MemoryMiB: 512},
	}, {
		Name: "model", Label: "Model", Definition: idOf("MODEL"), Instance: idOf("MODELRUN"),
		OwnerUID: &uid, Owner: "user", CID: 1003, PID: 4444, Image: "cuda", Release: 2, Started: exampleTime - 30,
		GPUs: []string{"0000:01:00.0"}, Driver: "nvidia-595.71.05", Kernel: "6.18.15-scuro-gpu", Programs: "arm64", PreviousBoot: true, NetworkBlocks: []string{helperipc.NetworkBlockUser, helperipc.NetworkBlockVM}, ExecState: "pending", Recovery: "The network was reconnected after a restart of the daemon",
		State: helperipc.StateRunning, Health: helperipc.HealthStarting, Channel: "waiting", TPM: helperipc.TPMWaiting,
		Spec: &helperipc.VMSpec{VCPUs: 4, MemoryMiB: 8192, Egress: 1, FullInternet: true},
	}}
}

func exampleBuild(digit string) buildinfo.Identity {
	return buildinfo.Identity{Version: "v0.1.0-alpha.1", Revision: strings.Repeat(digit, 40), SourceState: "clean",
		GoVersion: "go1.27.5", GOOS: "linux", GOARCH: "amd64", SHA256: "sha256:" + hexOf(digit), Agent: hexOf("c")}
}

func exampleVaults() []helperipc.VaultInfo {
	boot := vaultbackup.Boot{Image: "debian", ManifestDigest: "sha256:" + hexOf("a"), Cmdline: "console=hvc0 ro"}
	return []helperipc.VaultInfo{{
		Path: "/var/lib/scuro/vaults/web", ID: idOf("WEBVAULT"), Name: "web", MiB: 2048, Mode: helperipc.VaultSealed, OwnerUID: 1000, InUse: true,
		Boot: &boot, Upgrade: helperipc.VaultUpgradeReady, UpgradeChanges: []string{"image build"}, UpgradeID: hexOf("8"), UpgradeBoot: &boot,
		UsedMiB: 200, TotalMiB: 2048,
	}, {
		Path: "/var/lib/scuro/vaults/old", ID: idOf("OLDVAULT"), Name: "old", MiB: 1024, Mode: helperipc.VaultPlain, OwnerUID: 1000,
		Empty: true, Busy: true, UpgradeError: "the measurement failed", Error: "the record cannot be read",
	}}
}

func exampleActivity() *helperipc.NetActivity {
	at := func(s int64) time.Time { return time.Unix(exampleTime+s, 0).UTC() }
	return &helperipc.NetActivity{Instance: webInstance, Epoch: hexOf("a")[:32], Seq: 42, Since: at(0), Dropped: 1,
		Events: helperipc.NetActivityEvents{TooManyStreams: 3, RateLimited: 2, Malformed: 1},
		Entries: []helperipc.NetActivityRow{
			{Host: "files.example.org", Port: 443, Kind: "refused", Code: "no_rule", Count: 2, FirstSeen: at(60), LastSeen: at(61), LastSeq: 42, CanAllowRead: true},
			{Host: "api.example.com", Port: 443, Kind: "opened", Code: "opened", Count: 30, FirstSeen: at(10), LastSeen: at(50), LastSeq: 40},
			{Host: "", Port: 443, Kind: "refused", Code: "name_not_allowed", Count: 1, FirstSeen: at(5), LastSeen: at(5), LastSeq: 3},
		}}
}

func exampleDisks() []helperipc.DiskInfo {
	return []helperipc.DiskInfo{
		{Name: "disk", ID: idOf("DISKFILE"), Image: "imported", Bytes: 8 << 30, OwnerUID: 1000, InUse: true, Ephemeral: true, Created: exampleTime - 86400},
		{Name: "broken", Unreadable: true},
	}
}

func exampleImages() []helperipc.ImageInfo {
	return []helperipc.ImageInfo{{
		Name: "debian", Tier: "native", Release: 3, MinRelease: 3, Owner: "user", Bytes: 1 << 30, StoredBytes: 400 << 20,
		Manifest: "sha256:" + hexOf("a"), Publisher: hexOf("d"), Kernel: "6.18.15-scuro-cpu", KernelSHA256: hexOf("b"), AgentSHA256: hexOf("c"),
		NeedsVault: true, NeedsScratch: true, NeedsSources: []string{"deb.debian.org"}, NeedsLogin: true,
	},
		{Name: "imported", Tier: "fullvm", Boot: "disk", Bytes: 8 << 30, StoredBytes: 2 << 30, Manifest: "sha256:" + hexOf("9")},
		{Name: "broken", Error: "the signature is not valid"},
		{Name: "workbench-arm64", Tier: "native", Release: 1, Manifest: "sha256:" + hexOf("8"), Kernel: "6.18.15-scuro-cpu", KernelSHA256: hexOf("b"), Programs: "arm64"}}
}

// run runs a command against the backend in place and compares it with its
// example. It returns the base value of a review.
func (x *examples) run(t *testing.T, name string, status int, args ...string) (base string) {
	t.Helper()
	x.compare(t, name, status, args, func(stdout, stderr io.Writer) int {
		var out bytes.Buffer
		status := run(args, &out, stderr)
		var reply struct {
			Base string `json:"base"`
		}
		if json.Unmarshal(out.Bytes(), &reply) == nil {
			base = reply.Base
		}
		stdout.Write(out.Bytes())
		return status
	})
	return base
}

var (
	baseField    = regexp.MustCompile(`"base": "[^"]+"`)
	exampleRoots = map[string]string{} // temporary directory to the one in the example
)

func (x *examples) compare(t *testing.T, name string, status int, args []string, f func(stdout, stderr io.Writer) int) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	rc := f(&stdout, &stderr)
	if rc != status {
		t.Errorf("%s: scuro %s: status %d, want %d\n%s%s", name, strings.Join(args, " "), rc, status, &stdout, &stderr)
		return
	}
	plain := func(s string) string {
		for dir, shown := range exampleRoots {
			s = strings.ReplaceAll(s, dir, shown)
		}
		return s
	}
	got := jsonExample{Command: []string{"scuro"}, Status: rc, Errors: plain(stderr.String())}
	for i, a := range args {
		if i > 0 && args[i-1] == "-base" {
			a = hexOf("e") // it depends on the temporary directory
		}
		got.Command = append(got.Command, plain(a))
	}
	if stdout.Len() > 0 {
		text := baseField.ReplaceAllString(plain(stdout.String()), `"base": "`+hexOf("e")+`"`)
		if lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n"); len(lines) > 1 && json.Valid([]byte(lines[0])) {
			for _, line := range lines {
				if !json.Valid([]byte(line)) {
					t.Errorf("%s: scuro %s writes a line that is not JSON: %s", name, strings.Join(args, " "), line)
					return
				}
				got.Lines = append(got.Lines, json.RawMessage(line))
				checkValues(t, name, json.RawMessage(line))
			}
			text = ""
		} else if !json.Valid([]byte(text)) {
			t.Errorf("%s: scuro %s does not write JSON: %s", name, strings.Join(args, " "), text)
			return
		}
		if text != "" {
			got.Output = json.RawMessage(text)
			checkValues(t, name, got.Output)
		}
	}
	var file bytes.Buffer
	enc := json.NewEncoder(&file)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(got); err != nil {
		t.Fatal(err)
	}
	x.files[name] = true
	path := filepath.Join(testDir, "testdata/json", name+".json")
	old, err := os.ReadFile(path)
	if err == nil && bytes.Equal(old, file.Bytes()) {
		return
	}
	if err == nil {
		var was jsonExample
		if err := json.Unmarshal(old, &was); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if lost := lostNames(t, was.names(t), got.names(t)); len(lost) > 0 {
			t.Errorf("%s: a published Scuro Desktop reads these names. Keep them, with their types:\n  %s", name, strings.Join(lost, "\n  "))
			return
		}
	}
	if !*updateExamples {
		t.Errorf("%s: the output is not the one in testdata/json. If the change is meant, write the files again (see the top of json_examples_test.go).\ngot:\n%s", name, &file)
		return
	}
	if err := os.WriteFile(path, file.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

// exampleForms are the forms of the values that Scuro writes under these names.
// An example with another form would hide a mistake in a program that reads it.
var (
	idForm       = regexp.MustCompile(`^[A-Z2-7]{26}$`)
	digestForm   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	hexForm      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	exampleForms = map[string]*regexp.Regexp{
		"definition": idForm, "checked_definition": idForm, "instance": idForm, "last_instance": idForm, "vault_id": idForm,
		"manifest": digestForm, "manifest_digest": digestForm, "policy_hash": digestForm, "saved_policy_hash": digestForm,
		"agent_sha256": hexForm, "kernel_sha256": hexForm, "key_id": hexForm, "publisher": hexForm, "upgrade_id": hexForm, "pcr": hexForm,
	}
)

// checkValues checks the forms of the values in an example.
func checkValues(t *testing.T, name string, raw json.RawMessage) {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(name, err)
	}
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case []any:
			for _, e := range v {
				walk(e)
			}
		case map[string]any:
			if v["go_version"] != nil {
				var id buildinfo.Identity
				if b, err := json.Marshal(v); err != nil || json.Unmarshal(b, &id) != nil || id.Validate() != nil {
					t.Errorf("%s: %v is not a valid build", name, v)
				}
			}
			for key, e := range v {
				if text, ok := e.(string); ok && text != "" && exampleForms[key] != nil && !exampleForms[key].MatchString(text) {
					t.Errorf("%s: %q has not the form that Scuro writes for %s", name, text, key)
				}
				walk(e)
			}
		}
	}
	walk(v)
}

// lostNames lists the names of old that current does not have, or has with
// another type. The items of a list count as one.
func lostNames(t *testing.T, old, current json.RawMessage) []string {
	t.Helper()
	was, is := namesOf(t, old), namesOf(t, current)
	var lost []string
	for path, kinds := range was {
		for kind := range kinds {
			// Desktop reads a null and an absent name the same way, so a
			// null can go while the name stays with its real type.
			if !is[path][kind] && (kind != "null" || len(is[path]) == 0) {
				lost = append(lost, path+" ("+kind+")")
			}
		}
	}
	slices.Sort(lost)
	return lost
}

func namesOf(t *testing.T, raw json.RawMessage) map[string]map[string]bool {
	t.Helper()
	names := map[string]map[string]bool{}
	if len(raw) == 0 {
		return names
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	var walk func(path string, v any)
	walk = func(path string, v any) {
		kind := "null"
		switch v := v.(type) {
		case map[string]any:
			kind = "object"
			for k, e := range v {
				walk(path+"."+k, e)
			}
		case []any:
			kind = "list"
			for _, e := range v {
				walk(path+"[]", e)
			}
		case string:
			kind = "text"
		case float64:
			kind = "number"
		case bool:
			kind = "true or false"
		}
		if names[path] == nil {
			names[path] = map[string]bool{}
		}
		names[path][kind] = true
	}
	walk("", v)
	return names
}

func TestLostNames(t *testing.T) {
	old := json.RawMessage(`{"vms": [{"name": "a", "pid": 1}, {"name": "b", "image": "c"}], "log": null}`)
	for now, want := range map[string][]string{
		`{"vms": [{"name": "b", "pid": 2, "image": "c", "more": true}], "log": null}`: nil,
		`{"vms": [{"name": "b", "pid": "2"}], "log": null}`:                           {".vms[].image (text)", ".vms[].pid (number)"},
		``: {" (object)", ".log (null)", ".vms (list)", ".vms[] (object)", ".vms[].image (text)", ".vms[].name (text)", ".vms[].pid (number)"},
		`{"vms": [{"name": "b", "pid": 2, "image": "c"}]}`: {".log (null)"},
	} {
		if got := lostNames(t, old, json.RawMessage(now)); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", now, got, want)
		}
	}
	either := json.RawMessage(`[{"hosts": ["a"]}, {"hosts": null}]`)
	if got := lostNames(t, either, json.RawMessage(`[{"hosts": ["a"]}, {}]`)); len(got) > 0 {
		t.Errorf("a null of a name that stays: %q", got)
	}
}

// note records which fields of Scuro's own types v sets.
func (x *examples) note(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			x.note(v.Elem())
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			x.note(v.Index(i))
		}
	case reflect.Struct:
		typ := v.Type()
		if !strings.HasPrefix(typ.PkgPath(), "scuro/") {
			return
		}
		if x.seen[typ] == nil {
			x.seen[typ] = make([]bool, typ.NumField())
		}
		for i := range typ.NumField() {
			if !v.Field(i).IsZero() {
				x.seen[typ][i] = true
				x.note(v.Field(i))
			}
		}
	}
}

// checkSeen fails for a field that no example sets: it would be missing from
// the files, and nobody would see that Desktop does not know it.
func (x *examples) checkSeen(t *testing.T) {
	for typ, set := range x.seen {
		for i, ok := range set {
			f := typ.Field(i)
			tag := f.Tag.Get("json")
			switch {
			case ok || (tag == "" && !f.Anonymous) || tag == "-":
			case typ == reflect.TypeFor[helperipc.Response](): // no command writes a whole reply
			case typ == reflect.TypeFor[policy.Resources]() && f.Name == "MaxPIDs": // policies cannot set it yet
			case typ == reflect.TypeFor[vaultbackup.Boot]() && f.Name == "Architecture": // only on ARM, where Desktop does not run
			default:
				t.Errorf("no example sets %s.%s. Give it a value in json_examples_test.go", typ, f.Name)
			}
		}
	}
}

func (x *examples) checkFiles(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join(testDir, "testdata/json/*.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range paths {
		if name := strings.TrimSuffix(filepath.Base(p), ".json"); !x.files[name] {
			t.Errorf("no command writes the example %s", name)
		}
	}
}

// answers runs a scripted daemon that sends one reply for each operation.
func (x *examples) answers(t *testing.T, replies map[string]helperipc.Response) {
	t.Helper()
	x.note(reflect.ValueOf(x.vms()))
	for _, r := range replies {
		x.note(reflect.ValueOf(r))
	}
	scriptedDaemonLists(t, func(req helperipc.Request) helperipc.Response {
		if r, ok := replies[req.Op]; ok {
			return r
		}
		if req.Op == helperipc.OpList {
			return helperipc.Response{VMs: x.vms()}
		}
		return helperipc.Response{Error: "unexpected operation " + req.Op}
	}, true)
}

// home gives the test an empty home directory.
func home(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	exampleRoots[dir] = exampleHome
	t.Cleanup(func() { delete(exampleRoots, dir) })
	return dir
}

// vaultBackup saves a vault, then the same one without its image build.
func (x *examples) vaultBackup(t *testing.T) {
	dir := home(t)
	boot := exampleVaults()[0].Boot
	archive, _, pub := cliVaultArchive(t, vaultbackup.Manifest{Version: vaultbackup.Version, Name: "db", MiB: 16, Boot: boot})
	keys := filepath.Dir(pub)
	made, _, err := vaultbackup.Inspect(bytes.NewReader(archive), io.Discard)
	fingerprint := made.RecipientFingerprint
	if err != nil {
		t.Fatal(err)
	}
	exampleRoots[keys], exampleRoots[fingerprint] = exampleHome+"/keys", hexOf("f")[:32]
	was := saveImageBuild
	t.Cleanup(func() {
		saveImageBuild = was
		delete(exampleRoots, keys)
		delete(exampleRoots, fingerprint)
	})
	id := idOf("DBVAULT")
	vmCLIBackend(t, x.vms(), func(c net.Conn, req helperipc.Request) {
		proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{Vaults: []helperipc.VaultInfo{{Name: "db", ID: id}}}, helperipc.MaxFrame)
		c.Write(archive)
	})
	saveImageBuild = func(context.Context, string, string, string) error { return nil }
	args := []string{"vault", "backup", "-json", "-with-image", "-id", id, "-recipient-file", pub, "-o"}
	x.run(t, "vault-backup", 0, append(args, filepath.Join(dir, "db.scuro-vault"), "db")...)
	saveImageBuild = func(context.Context, string, string, string) error {
		return errors.New("the image build is not installed")
	}
	x.run(t, "vault-backup-no-image", 1, append(args, filepath.Join(dir, "db-2.scuro-vault"), "db")...)
}

// lists are the commands that only read the daemon.
func (x *examples) lists(t *testing.T) {
	home(t)
	x.answers(t, map[string]helperipc.Response{
		helperipc.OpInfo:         {Info: exampleDetail()},
		helperipc.OpVaults:       {Vaults: exampleVaults()},
		helperipc.OpDisks:        {Disks: exampleDisks()},
		helperipc.OpImages:       {Images: exampleImages()},
		helperipc.OpForwardCheck: {ForwardCode: proto.CodeOK},
		helperipc.OpNetActivity:  {NetActivity: exampleActivity()},
		helperipc.OpLimits:       {Limits: exampleLimits()},
	})
	x.run(t, "ps", 0, "ps", "-a", "-json")
	x.run(t, "info", 0, "info", "-json", "@web")
	x.run(t, "net-activity", 0, "net", "activity", "-json", "-instance", webInstance, "@web")
	x.run(t, "limits-show", 0, "limits", "show", "-json")
	x.run(t, "vault-ls", 0, "vault", "ls", "-json")
	x.run(t, "disk-ls", 0, "disk", "ls", "-json")
	x.run(t, "image-ls", 0, "image", "ls", "-json")
	x.run(t, "forward-check", 0, "forward", "check", "-json", "@web", "8080")
	x.run(t, "image-prune-dry-run", 0, "image", "prune", "-dry-run", "-json")
	x.attest(t)
	x.execChecks(t)
	x.session(t)
	x.watch(t)
	x.terminal(t)

	was := listForwards
	t.Cleanup(func() { listForwards = was })
	rows := exampleForwards()
	x.note(reflect.ValueOf(rows))
	listForwards = func() ([]app.ForwardRow, error) { return rows, nil }
	x.run(t, "forward-ls", 0, "forward", "ls", "-json")

	scriptedDaemonLists(t, func(req helperipc.Request) helperipc.Response {
		switch req.Op {
		case helperipc.OpList:
			return helperipc.Response{}
		case helperipc.OpForwardCheck:
			return helperipc.Response{ForwardCode: proto.CodeConnectFailed, Error: "nothing in web listens on port 8080"}
		case helperipc.OpNetActivity:
			return helperipc.Response{Error: "unexpected control fields"} // an alpha 2 service
		}
		return helperipc.Response{Error: "there is no VM called web"}
	}, true)
	x.run(t, "ps-empty", 0, "ps", "-a", "-json")
	x.run(t, "info-missing", 1, "info", "-json", "@web")
	x.run(t, "net-activity-old-service", 1, "net", "activity", "-json", "-instance", webInstance, "@web")
	x.run(t, "forward-check-closed", 1, "forward", "check", "-json", "@web", "8080")
}

// watch has each kind of record. The budget is known in one and not in the other.
func (x *examples) watch(t *testing.T) {
	at := func(s int64) time.Time { return time.Unix(exampleTime+s, 0).UTC() }
	allocated := helperipc.WatchAllocated{VCPUs: 2, MemoryMiB: 1024, ScratchMiB: 1024, VaultMiB: 2048}
	counter := func(scope, direction string, used *uint64) helperipc.WatchCounter {
		return helperipc.WatchCounter{Scope: scope, Direction: direction, UsedBytes: used, LimitBytes: 100 << 20}
	}
	rec := func(seq uint64, kind string, r helperipc.WatchRecord) helperipc.WatchRecord {
		r.Record, r.Seq, r.At, r.Name, r.Instance = kind, seq, at(int64(seq)), "web", webInstance
		return r
	}
	watchRecords = []helperipc.WatchRecord{
		rec(1, helperipc.WatchSnapshot, helperipc.WatchRecord{
			VM:        &helperipc.WatchVM{Label: "Web server", State: helperipc.StateRunning, Started: at(-3600)},
			Resources: &helperipc.WatchResources{Allocated: allocated, Reason: helperipc.WatchWaiting},
			Network: &helperipc.WatchNetwork{NetActivity: *exampleActivity(), Destinations: 4, Repeats: 32, Refused: []helperipc.DeniedInfo{
				{At: exampleTime + 1, Kind: "route", Code: "denied", Dest: "db:5432", Reason: "No route to this VM"}}},
			Budget: &helperipc.WatchBudget{Limited: true, State: "ok", Period: "day", ResetsAt: ptr(at(86400)), PerDestination: true, More: 1,
				Counters: []helperipc.WatchCounter{counter("host:api.example.com", "upload", ptr(uint64(12<<20))), counter("host:api.example.com", "download", ptr(uint64(0)))}},
			Controls: &helperipc.WatchControls{NetworkBlocks: []string{}, Actions: []string{"stop", "pause", "network_block"},
				PolicyHash: "sha256:" + hexOf("1"), SavedPolicyHash: "sha256:" + hexOf("2")},
		}),
		rec(2, helperipc.WatchUpdate, helperipc.WatchRecord{
			VM: &helperipc.WatchVM{Label: "Web server", State: helperipc.StateRunning, Health: helperipc.HealthOK, ExecState: "ready", Started: at(-3600)},
			Resources: &helperipc.WatchResources{Allocated: allocated, Used: &helperipc.WatchUsed{SampledAt: at(2), IntervalMS: 1004, CPUPercent: ptr(12),
				MemoryMiB: 300, MemoryTotalMiB: 978, ScratchMiB: 10, ScratchTotalMiB: 1024, VaultMiB: 200, VaultTotalMiB: 2048}},
		}),
		rec(3, helperipc.WatchUpdate, helperipc.WatchRecord{
			VM:       &helperipc.WatchVM{Label: "Web server", State: helperipc.StateUnavailable, Reason: "The Scuro helper does not answer: connection refused", Started: at(-3600)},
			Budget:   &helperipc.WatchBudget{Limited: true, State: "unknown", Period: "run", Counters: []helperipc.WatchCounter{counter("vm", "upload", nil)}},
			Controls: &helperipc.WatchControls{NetworkBlocks: []string{helperipc.NetworkBlockVM}, Actions: []string{"stop", "pause", "network_restore"}, PolicyHash: "sha256:" + hexOf("1")},
		}),
		rec(4, helperipc.WatchHeartbeat, helperipc.WatchRecord{}),
		rec(5, helperipc.WatchEnded, helperipc.WatchRecord{End: &helperipc.WatchEnd{Reason: helperipc.WatchReplaced, Instance: idOf("WEBNEXT")}}),
	}
	x.note(reflect.ValueOf(watchRecords))
	x.answers(t, map[string]helperipc.Response{helperipc.OpWatch: {}})
	x.run(t, "watch", 0, "watch", "-json", "-instance", webInstance, "@web")
	x.answers(t, map[string]helperipc.Response{helperipc.OpWatch: {Error: "web is not running. Only a running VM has a status stream"}})
	x.run(t, "watch-stopped", 1, "watch", "-json", "@web")
}

// terminal is a shell that prints some text in colors and ends, and one in a VM
// that is stopped.
func (x *examples) terminal(t *testing.T) {
	for _, name := range []string{"terminal", "terminal-lost"} {
		vaultCLIBackend(t, func(c net.Conn, _ helperipc.Request) {
			proto.WriteMax(c, daemon.TypeResponse, helperipc.Response{}, helperipc.MaxFrame)
			in := proto.ExecFrameReader{R: c}
			in.ReadFrame() // the first key
			proto.WriteExecFrame(c, proto.ExecStdout, []byte("\x1b[1;2;3;4;7;9;32;48;2;1;2;3mann@web\x1b[0m:\x1b[38;5;12m~\x1b[0m$ 日 "+strings.Repeat("x", 25)))
			if in.ReadFrame(); name == "terminal" {
				proto.WriteExecFrame(c, proto.ExecStdout, []byte("\r\nexit"))
				proto.WriteExecFrame(c, proto.ExecExit, proto.ExecStatus(0))
			}
		})
		args := []string{"terminal", "-json", "-cols", "30", "-rows", "3", "-instance", webInstance, "@web"}
		x.compare(t, name, 0, args, func(stdout, stderr io.Writer) int {
			in, requests := io.Pipe()
			out := &eachRecord{seen: make(chan bool, 9)}
			go func() {
				for _, key := range []string{`{"key":"Enter"}`, `{"key":"d","ctrl":true}`} {
					<-out.seen
					io.WriteString(requests, key+"\n")
				}
			}()
			defer requests.Close()
			status := terminalCmd(args[1:], in, out, stderr)
			io.WriteString(stdout, out.String())
			return status
		})
	}
}

// eachRecord reports each record. A record is one Write.
type eachRecord struct {
	bytes.Buffer
	seen chan bool
}

func (w *eachRecord) Write(b []byte) (int, error) {
	defer func() { w.seen <- true }()
	return w.Buffer.Write(b)
}

// session runs a command that prints, makes a file and asks for a command that a
// session does not start.
func (x *examples) session(t *testing.T) {
	program := filepath.Join(t.TempDir(), "scuro")
	if err := os.WriteFile(program, []byte("#!/bin/sh\necho '{\"schema_version\":1,\"vms\":[]}'\necho 'Warning: An example' >&2\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	defer func(old func() (string, error)) { sessionProgram = old }(sessionProgram)
	sessionProgram = func() (string, error) { return program, nil }
	args := []string{"session", "-json"}
	x.compare(t, "session", 0, args, func(stdout, stderr io.Writer) int {
		in, requests := io.Pipe()
		out := &untilEnd{ended: make(chan bool, 3)}
		go func() {
			io.WriteString(requests, `{"id":1,"run":["ps","-json"]}`+"\n")
			<-out.ended
			io.WriteString(requests, `{"id":2,"file":{"name":"policy.json","data":"e30K"}}`+"\n")
			io.WriteString(requests, `{"id":2,"close":true}`+"\n")
			<-out.ended
			io.WriteString(requests, `{"id":3,"run":["session","-json"]}`+"\n")
			<-out.ended
			requests.Close()
		}()
		status := sessionCmd(args[1:], in, out, stderr)
		account := regexp.MustCompile(`"user":"[^"]*","uid":\d+`)
		// The two parts of the output arrive in any order.
		text := regexp.MustCompile(`"path":"[^"]*"`).ReplaceAllString(out.String(), `"path":"/run/user/1000/scuro-session-1/2/policy.json"`)
		lines := strings.SplitAfter(account.ReplaceAllString(text, `"user":"user","uid":1000`), "\n")
		if len(lines) > 2 && strings.Contains(lines[1], "stderr") {
			lines[1], lines[2] = lines[2], lines[1]
		}
		io.WriteString(stdout, strings.Join(lines, ""))
		return status
	})
}

// untilEnd reports each end record. A record is one Write.
type untilEnd struct {
	bytes.Buffer
	ended chan bool
}

func (w *untilEnd) Write(b []byte) (int, error) {
	if bytes.Contains(b, []byte(`"record":"end"`)) {
		defer func() { w.ended <- true }()
	}
	return w.Buffer.Write(b)
}

// execChecks ask for a shell: one that works, and a guest agent from before alpha 5.
func (x *examples) execChecks(t *testing.T) {
	check := []string{"exec", "-check", "-tty", "-wait", "30", "-json", "-instance", webInstance, "@web"}
	x.answers(t, map[string]helperipc.Response{helperipc.OpExec: {}})
	x.run(t, "exec-check", 0, check...)
	x.answers(t, map[string]helperipc.Response{helperipc.OpExec: {ExecCode: proto.CodeUnsupported, Error: "exec in web: the guest agent is older than this host and cannot run this request. Rebuild the image with the current guest agent"}})
	x.run(t, "exec-check-unsupported", 1, check...)
}

// attest has a VM that passes, one that started another image than the signed
// one, and one whose record the TPM did not confirm.
func (x *examples) attest(t *testing.T) {
	defer func(old func(*helperipc.Attestation) (string, string, error)) { signedBoot = old }(signedBoot)
	cmdline := `console=hvc0 dm-mod.create="root,,,ro,0 20480 verity 1 /dev/vda /dev/vda 4096 4096 2560 2561 sha256 ` + hexOf("6") +
		` 00ff" root=/dev/dm-0 scuro.tpm=on scuro.kernel_sha256=` + hexOf("b")
	good := helperipc.Attestation{Instance: webInstance, Verified: true, PCR: hexOf("5"),
		Events: []tpm.Event{{Name: tpm.EventCmdline, Value: cmdline}, {Name: tpm.EventAgent, Value: hexOf("c")},
			{Name: tpm.EventWorkload, Value: hexOf("7")}, {Name: tpm.EventStart, Value: "/usr/lib/systemd/systemd"}},
		Image: "debian", Manifest: "sha256:" + hexOf("a"), KernelSHA256: hexOf("b"), Policy: "sha256:" + hexOf("1"), ChannelKeyExchange: "X25519MLKEM768"}
	unverified := good
	unverified.Verified, unverified.Problem, unverified.KernelKind = false, "the quote is not signed by the key of this VM", "gpu"
	for _, c := range []struct {
		name   string
		status int
		root   string
		reply  helperipc.Attestation
	}{{"attest", 0, hexOf("6"), good}, {"attest-image-failed", 1, hexOf("0"), good}, {"attest-quote-failed", 1, hexOf("6"), unverified}} {
		signedBoot = func(a *helperipc.Attestation) (string, string, error) { return c.root, a.KernelSHA256, nil }
		x.answers(t, map[string]helperipc.Response{helperipc.OpAttest: {Attest: &c.reply}})
		x.run(t, c.name, c.status, "attest", "-json", "@web")
	}
}

func exampleForwards() []app.ForwardRow {
	return []app.ForwardRow{{Unit: "scuro-forward-web-8080.service", Name: "web", Port: "8080", State: "active", Listen: "127.0.0.1:18080",
		Key: exampleHome + "/.config/scuro/forward-web-8080.key", NeedsKey: ptr(true)}}
}

func exampleDetail() *helperipc.VMDetail {
	denied := helperipc.DeniedInfo{Code: "policy_denied", Kind: "egress", At: exampleTime - 10, Dest: "example.org:443", Reason: "no egress rule allows it"}
	return &helperipc.VMDetail{Label: "Web server", SavedPolicyHash: "sha256:" + hexOf("2"), SavedChanges: []string{"- egress to example.com:443"}, LastStream: &denied,
		Live: true, VCPUs: 2, MemoryMiB: 1024, ScratchMiB: 1024, VaultMiB: 2048, Disk: "ephemeral", MaxPIDs: 512, Tier: "native",
		GPUMode: "vfio", GPUDevices: []string{"0000:01:00.0"}, Volumes: []string{"models -> /models"},
		Egress: []string{"example.com 443 [read-only]", "*:22"}, FullInternet: true, Routes: []string{"db:5432"}, Listen: []string{"8080 <- host,api"},
		Secrets: []string{"api-key -> api.example.com via Authorization"}, HostExec: true, ConnRate: "10/s, burst 20", InspectRPM: 60,
		Budget: []string{"Upload 12 of 100 MiB"}, BudgetState: "ok", BudgetResets: "Midnight UTC", Denied: []helperipc.DeniedInfo{denied},
		SecureChannel: "required", EndToEnd: "required", ScratchEnc: "required", VaultSeal: "required", BootTPM: "required", VRAMWipe: "required", Rollback: "required",
		PolicyHash: "sha256:" + hexOf("1")}
}

// host are the commands that read this host. Its state is made up here.
func (x *examples) host(t *testing.T) {
	dir := home(t)

	x.compare(t, "build-list", 0, []string{"build", "-list", "-json"}, func(stdout, stderr io.Writer) int {
		return writeJSON(stdout, stderr, "recipes", []buildRecipe{
			{"base", "Small Debian image that demonstrates scoped network access"},
			{"workbench", "Debian workspace with Python, Git and command-line tools"},
		})
	})
	buildPlan := func(made previewPolicy, stdout, stderr io.Writer) int {
		builderPolicy, err := imagebuild.BuilderVMPolicy("scuro-builder")
		if err != nil {
			t.Fatal(err)
		}
		p := buildPreview{
			Name: "workbench", Backend: "builder", BackendAvailable: true, Architecture: "amd64", Programs: "amd64", Release: "trixie", Snapshot: "20261227T000000Z",
			SourceDateEpoch: 1798329600, Install: true, Packages: []string{"bash", "git", "python3"},
			BuilderSource:         "https://snapshot.debian.org/archive/debian/20261227T000000Z/",
			BuilderSecuritySource: "https://snapshot.debian.org/archive/debian-security/20261227T000000Z/",
			BuilderPolicy:         builderPolicy,
			Kernel:                previewKernel{Kind: "cpu", Version: "6.18.71-scuro-cpu", Release: 3, Architecture: "amd64", SHA256: hexOf("a"), EROFSZip: []string{}, Programs: []string{"arm64"}},
			Compression:           "none", Requested: "lz4",
			Signing:  previewSigning{EnrollHint: "scuro image key-status -name workbench"},
			Workload: previewWorkload{Argv: []string{"/usr/bin/sleep", "infinity"}, UID: 1000, GID: 1000, LoginHome: "/scratch"},
			Policy:   made,
			Warnings: []string{}, SavesRecipe: true,
		}
		if err := p.write(stdout, stderr); err != nil {
			t.Fatal(err)
		}
		return 0
	}
	const shipped = "/usr/share/scuro/images/workbench/policy.json"
	x.compare(t, "build-preview", 0, []string{"build", "-dry-run", "-json", "workbench"}, func(stdout, stderr io.Writer) int {
		return buildPlan(previewPolicy{Action: policyTemplate, Path: shipped}, stdout, stderr)
	})
	x.compare(t, "build-preview-yes", 0, []string{"build", "-dry-run", "-json", "-y", "workbench"}, func(stdout, stderr io.Writer) int {
		raw, err := os.ReadFile("../../images/workbench/policy.json")
		if err != nil {
			t.Fatal(err)
		}
		pol, err := policy.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return buildPlan(previewPolicy{policyWrite, "/home/ann/.config/scuro/policies/workbench.json", pol}, stdout, stderr)
	})

	x.compare(t, "image-key-status", 0, []string{"image", "key-status", "-json", "-name", "workbench"}, func(stdout, stderr io.Writer) int {
		s := localSigner{problem: "missing"}
		return s.writeStatus("workbench", true, stdout, stderr)
	})

	x.compare(t, "version", 0, []string{"version", "-json"}, func(stdout, _ io.Writer) int {
		build := exampleBuild("a")
		x.note(reflect.ValueOf(build))
		if err := writeVersionJSON(stdout, build); err != nil {
			t.Fatal(err)
		}
		return 0
	})

	x.compare(t, "doctor", 1, []string{"doctor", "-json"}, func(stdout, stderr io.Writer) int {
		return writeDoctorJSON(stdout, stderr, "Debian GNU/Linux 13 (trixie)", "6.12.57+deb13-amd64", []doctor.Result{
			{Level: doctor.OK, Msg: "KVM is available"},
			{Level: doctor.Warn, Msg: "mkosi is not installed", Hint: "Install it to build images", Group: doctor.ImageBuilds},
			{Level: doctor.Bad, Msg: "the scuro daemon does not run", Hint: "Start it: systemctl start scuro"},
		})
	})
	x.note(reflect.ValueOf(app.DoctorFinding{Level: "ok", Message: "m", Hint: "h", Group: "required"}))

	items := []upgrade.Item{
		{Component: upgrade.Programs, Name: "scuro", State: upgrade.Current, Installed: "v0.1.0-alpha.1", Action: upgrade.NoAction},
		{Component: upgrade.Images, Name: "debian", State: upgrade.Outdated, Installed: "Release 3", Available: "Release 4", Reason: "a newer build is in the package",
			Action: upgrade.Install, WaitsFor: []string{"web"}},
		{Component: upgrade.Machines, Name: "web", Label: "Web server", State: upgrade.Outdated, Reason: "it uses an older kernel", Action: upgrade.Restart, NeedsRestart: true},
		{Component: upgrade.GPU, Name: "nvidia", State: upgrade.Outdated, Installed: "595.71.05", Available: "595.80", Action: upgrade.Manual,
			Command: "scuro build nvidia", Note: "Build the driver volume"},
		{Component: upgrade.Kernel, Name: "cpu", State: upgrade.Outdated, Installed: "6.18.15-scuro-cpu", Available: "6.18.20-scuro-cpu", Action: upgrade.Install},
		{Component: upgrade.Images, Name: "own", State: upgrade.Unknown, Action: upgrade.NoAction, Note: "Its build file is not on this host"},
		{Component: upgrade.Images, Name: "workbench", State: upgrade.Outdated, Installed: "Release 2", Reason: "Contains an outdated guest agent", Action: upgrade.Manual,
			Command: "scuro upgrade -image workbench", Note: "No recipe is saved for this image. After a review, the isolated builder can build it again",
			Rebuild: &upgrade.ImageRebuild{State: upgrade.NeedsReview, Recipe: "workbench of Scuro", Problems: []string{"No recipe is saved for this image"}, Review: "sha256:" + hexOf("a"),
				Snapshot: "20261227T000000Z", NewerSnapshot: "20270101T000000Z", NewPackages: true, KernelSHA256: hexOf("b"), AgentSHA256: hexOf("c"), Signer: hexOf("d"),
				Changes: &upgrade.RebuildChanges{AgentChanges: true, Debian: "trixie", Programs: "arm64", Packages: []string{"git", "python3"}, Known: true, Added: []string{"git"}, Removed: []string{"vim"},
					Builder: upgrade.RebuildBuilder{VCPUs: 2, MemoryMiB: 2048, VaultMiB: 6144, Reads: []string{"deb.debian.org", "snapshot.debian.org"}}},
				UsedBy: []string{"lab"}}},
	}
	kernel := &items[len(items)-1].Rebuild.Changes.Kernel
	kernel.Installed, kernel.New, kernel.Changes = "6.18.60-scuro-cpu", "6.18.71-scuro-cpu", true
	x.note(reflect.ValueOf(items))
	x.note(reflect.ValueOf(app.UpgradeItem{Item: items[0], Ready: true}))
	check := []string{"upgrade", "-check", "-json", "-offline"}
	upgradeCheck := func(items []upgrade.Item) func(stdout, stderr io.Writer) int {
		return func(stdout, stderr io.Writer) int {
			u := &upgrader{o: upgradeOptions{json: true, offline: true}, out: stdout, err: stderr, plan: upgrade.Plan{Items: items},
				facts: &app.UpgradeFacts{Facts: upgrade.Facts{Machines: []upgrade.Machine{{Name: "lab", Image: "workbench"}}}}}
			return u.check()
		}
	}
	x.compare(t, "upgrade-check", upgradeExists, check, upgradeCheck(items))
	x.compare(t, "upgrade-check-current", 0, check, upgradeCheck(items[:1]))
	one := items[len(items)-1]
	one.Action, one.Available, one.Command, one.Note = upgrade.Rebuild, "New Build", "", ""
	x.compare(t, "upgrade-check-image", upgradeExists, append(slices.Clone(check), "-image", "workbench"), upgradeCheck([]upgrade.Item{one}))

	store := `{"version": 2, "peers": [
	  {"name": "attic", "address": "192.0.2.10:7443", "fingerprint": "` + hexOf("f") + `", "paired_at": "2026-01-01T00:00:00Z"},
	  {"name": "cellar", "fingerprint": "` + hexOf("0") + `", "paired_at": "2026-01-01T00:00:00Z"}]}`
	peers := filepath.Join(dir, "peers")
	if err := os.Mkdir(peers, 0o700); err != nil {
		t.Fatal(err)
	}
	writeProjectFile(t, filepath.Join(peers, "peers.json"), store)
	saved, err := peer.LoadStore(peers)
	if err != nil {
		t.Fatal(err)
	}
	x.note(reflect.ValueOf(saved.Peers))
	x.compare(t, "peer-ls", 0, []string{"peer", "ls", "-json"}, func(stdout, stderr io.Writer) int {
		return peerLs(peers, []string{"-json"}, stdout, stderr)
	})

	data := x.report(t)
	x.note(reflect.ValueOf(data))
	x.compare(t, "report", 0, []string{"report", "-json"}, func(stdout, stderr io.Writer) int { return writeReportJSON(stdout, stderr, data, true) })
	unread := &app.ReportData{User: "user", UID: 1000, Host: "workstation", At: time.Unix(exampleTime, 0),
		Missing: []string{"VMs: the daemon does not answer"}, Unread: map[string]string{"Machines": "the daemon does not answer"}}
	x.compare(t, "report-unread", 0, []string{"report", "-json"}, func(stdout, stderr io.Writer) int { return writeReportJSON(stdout, stderr, unread, true) })
}

func (x *examples) report(t *testing.T) *app.ReportData {
	t.Helper()
	installed, running := exampleBuild("a"), exampleBuild("b")
	web, err := policy.Load(accessFile(t, "web"))
	if err != nil {
		t.Fatal(err)
	}
	data := &app.ReportData{
		User: "user", UID: 1000, Host: "workstation", At: time.Unix(exampleTime, 0),
		Kernels: []app.KernelInfo{
			{Release: 3, KeyID: hexOf("d"), Kind: "cpu", Path: "/usr/share/scuro/kernel/vmlinuz-cpu", Version: "6.18.15-scuro-cpu", Label: "managed", SHA256: hexOf("b"), Built: exampleTime - 86400},
			{Kind: "gpu", Path: "/usr/share/scuro/kernel/vmlinuz-gpu", Error: "not found"},
			{Kind: "custom", Path: "/opt/kernel/vmlinuz", Label: "custom", Error: "not a kernel image"}},
		Builds: []buildinfo.Component{
			{Component: "daemon_router", Running: &running, Installed: &installed, Status: "different", SourceDiffers: true, Note: "Restart the service"},
			{Component: "guest_agent", VM: "web", Running: &running, Installed: &installed, Status: "matching"}},
		VMs: x.vms(), Images: exampleImages(), Vaults: exampleVaults(), Disks: exampleDisks(), Forwards: exampleForwards(),
		Net: []helperipc.VMNet{
			{Name: "web", Running: true, Owner: "user", E2E: true, Routes: []helperipc.NetRoute{{To: "db", Port: 5432}, {To: "gone", Port: 80}},
				Remote: []helperipc.NetRemote{{Peer: "attic", VM: "files", Port: 445}}, HostPorts: []int{8123}, Internal: []string{"10.1.2.0/24", "10.2.3.0/24"}},
			{Name: "db", Owner: "user", Listen: []helperipc.NetListen{{Port: 5432, From: []string{"api"}}}},
			{Name: "model", Running: true, Owner: "user", FullInternet: true}},
		Cards: []helperipc.GPUCard{
			{Addr: "0000:01:00.0", ID: "10de:2484", Group: 1, Driver: "vfio-pci", State: helperipc.CardHeld, Holder: "model", Others: []string{"0000:01:00.1"}},
			{Addr: "0000:02:00.0", ID: "10de:2204", Group: 2, Driver: "nvidia", State: helperipc.CardHost, HoldReason: "a host program uses it", Displays: []string{"DP-1"}, Problems: []string{"the desktop runs on this card"}}},
		Secrets: []helperipc.TypedSecretInfo{{SecretInfo: helperipc.SecretInfo{Name: "api-key", OwnerUID: 1000, Bytes: 40, Set: exampleTime - 86400, Sealed: true, Locked: true, UsedBy: []string{"web"}},
			Type: credential.APIKey, Schema: 1, Revision: 2, Fields: []string{"value"}}},
		Policies: []app.PolFile{
			{Path: exampleHome + "/.config/scuro/policies/web.json", Dir: "~/.config/scuro/policies", File: "web.json", Text: []byte("{}"), Pol: web, Writable: true},
			{Path: exampleHome + "/.config/scuro/policies/broken.json", Dir: "~/.config/scuro/policies", File: "broken.json", Problems: []string{"version: use 1"}}},
		Firewall: &firewall.Settings{RouterUID: 990, VMUIDFirst: 200000, VMUIDLast: 265535, HostPorts: []int{8123}, Internal: []string{"10.1.2.0/24", "10.2.0.0/16"}},
		Limits:   exampleLimits(),
		Missing:  []string{"Peers: the list cannot be read"},
		Unread:   map[string]string{"Secrets": "the store is locked"},
	}
	return data
}

// changes are the commands that change VMs, with the reply of a daemon that
// did the work.
func (x *examples) changes(t *testing.T) {
	dir := home(t)
	webFile := filepath.Join(dir, "web.json")
	writeProjectFile(t, webFile, readProjectFile(t, accessFile(t, "web")))
	// A start has a new instance.
	started := func(i int) helperipc.Response {
		vm := x.vms()[i]
		vm.State, vm.Instance, vm.LastInstance, vm.Started = helperipc.StateRunning, idOf("NEWRUN"), "", exampleTime
		return helperipc.Response{VMs: []helperipc.VMInfo{vm}}
	}
	const web, db = 0, 1
	plan := &helperipc.StartPlan{Name: "db", Image: "debian", Release: 3, Kernel: "6.18.15-scuro-cpu", KernelSHA256: hexOf("b"), Programs: "arm64", DriverVolume: "nvidia-595.71.05",
		ImportedDiskSize: 8 << 30, VaultMiB: 2048, ExistingVaultMiB: 2048, Capacity: exampleCapacity()}
	replies := map[string]helperipc.Response{
		helperipc.OpStartPlan:  {StartPlan: plan},
		helperipc.OpStartSaved: started(db),
		helperipc.OpRestart:    started(web),
		helperipc.OpStop:       {}, helperipc.OpPause: {}, helperipc.OpResume: {}, helperipc.OpRemove: {},
		helperipc.OpCreate: {VMs: []helperipc.VMInfo{{Name: "file-server", Definition: idOf("FILESERVER"), State: helperipc.StateStopped}}},
		helperipc.OpLabel:  {VMs: []helperipc.VMInfo{{Name: "web", Label: "Front end"}}},
		helperipc.OpClone:  {VMs: []helperipc.VMInfo{{Name: "database-copy", Definition: idOf("DBCOPY"), State: helperipc.StateStopped}}},
		helperipc.OpClonePlan: {ClonePlan: &helperipc.ClonePlan{Source: "db", SourceDefinition: dbDefinition, Name: "database-copy", Label: "Database copy", Image: "debian",
			Policy: strings.Replace(string(readProjectFile(t, webFile)), `"web"`, `"database-copy"`, 1), LoginKeys: 1, RulesDiffer: true, Base: hexOf("e")}},
		helperipc.OpVaults: {Vaults: []helperipc.VaultInfo{{Name: "db", MiB: 2048, Mode: helperipc.VaultSealed}}},
		helperipc.OpDisks:  {Disks: []helperipc.DiskInfo{{Name: "db", Bytes: 8 << 30}}},
		helperipc.OpNetwork: {Net: []helperipc.VMNet{
			{Name: "web", Running: true, Routes: []helperipc.NetRoute{{To: "db", Port: 5432}}}, {Name: "db"}}},
	}
	x.answers(t, replies)
	x.run(t, "start-dry-run", 0, "start", "-dry-run", "-json", "-instance", dbLastInstance, "-definition", dbDefinition, "@db")
	x.run(t, "start", 0, "start", "-json", "-instance", dbLastInstance, "-definition", dbDefinition, "@db")
	x.run(t, "restart", 0, "restart", "-json", "-instance", webInstance, "@web")
	x.run(t, "stop", 0, "stop", "-json", "-instance", webInstance, "@web")
	x.run(t, "pause", 0, "pause", "-json", "-instance", webInstance, "@web")
	x.run(t, "resume", 0, "resume", "-json", "-instance", diskInstance, "@disk")
	x.run(t, "rename", 0, "rename", "-json", "-definition", webDefinition, "--", "@web", "Front end")
	x.run(t, "rm-dry-run", 0, "rm", "-dry-run", "-json", "-definition", dbDefinition, "@db")
	x.run(t, "rm-dry-run-refused", 1, "rm", "-dry-run", "-json", "-definition", webDefinition, "@web")
	x.run(t, "rm", 0, "rm", "-y", "-json", "-definition", dbDefinition, "@db")
	// disk was paused before. After the resume, web did not run again.
	control := func(state, problem string, managed bool) *helperipc.ControlStatus {
		return &helperipc.ControlStatus{Durable: true, VM: []helperipc.ControlVM{{Name: "disk", State: helperipc.StatePaused, Managed: managed},
			{Name: "model", State: helperipc.StateRunning, GPU: true}, {Name: "web", State: state, Managed: managed, Resumes: managed, Problem: problem}}}
	}
	free, blocked := control(helperipc.StateRunning, "", false), control(helperipc.StateRunning, "", false)
	blocked.Network, blocked.TrafficBlocked = true, true
	paused := control(helperipc.StatePaused, "", true)
	paused.VMs, paused.TrafficBlocked, paused.VM[1].State, paused.VM[1].Managed, paused.VM[1].Resumes = true, true, helperipc.StatePaused, true, true
	paused.VM[0].Resumes = false
	partly := control(helperipc.StatePaused, "QMP unavailable", true)
	partly.VMs, partly.Releasing, partly.TrafficBlocked, partly.VM[0].Managed = true, true, true, false
	host := control(helperipc.StatePaused, "", true)
	host.All, host.Network, host.VMs, host.HostNetwork, host.HostVMs, host.TrafficBlocked, host.Unknown = true, true, true, true, true, true, 1
	host.Problem = "Cannot inspect live VMs: the helper does not answer"
	controls := func(changed *helperipc.ControlStatus, problem string) {
		x.answers(t, map[string]helperipc.Response{helperipc.OpControlStatus: {Control: changed}, helperipc.OpControl: {Control: changed, Error: problem}})
	}
	controls(free, "")
	x.run(t, "control-status", 0, "control", "status", "-json")
	x.run(t, "control-network-restore", 0, "control", "network", "restore", "-y", "-json")
	x.run(t, "control-vms-resume", 0, "control", "vms", "resume", "-y", "-json")
	controls(blocked, "")
	x.run(t, "control-network-block", 0, "control", "network", "block", "-y", "-json")
	controls(paused, "")
	x.run(t, "control-vms-pause", 0, "control", "vms", "pause", "-y", "-json")
	controls(partly, "the change is not complete, so the network stays blocked: web: QMP unavailable")
	x.run(t, "control-vms-resume-partial", 1, "control", "vms", "resume", "-y", "-json")
	controls(host, "")
	x.run(t, "control-status-host", 0, "control", "status", "-all", "-json")
	// The network of one VM, and a user who tries to end the block of root.
	one := func(name, problem string, status int, args ...string) {
		c := &helperipc.ControlStatus{Durable: true, VM: []helperipc.ControlVM{{Name: "web", State: helperipc.StateRunning,
			NetworkBlocked: name != "control-network-restore-vm", NetworkByRoot: problem != ""}}}
		x.answers(t, map[string]helperipc.Response{helperipc.OpControl: {Control: c, Error: problem}})
		x.run(t, name, status, append([]string{"control", "network"}, args...)...)
	}
	one("control-network-block-vm", "", 0, "block", "-y", "-json", "-instance", webInstance, "@web")
	one("control-network-restore-vm", "", 0, "restore", "-y", "-json", "-instance", webInstance, "@web")
	one("control-network-restore-vm-refused", "root blocked the network of web. Only root can restore it", 1, "restore", "-y", "-json", "-instance", webInstance, "@web")
	x.answers(t, replies)

	x.compare(t, "cp", 0, []string{"cp", "-json", "-stdin-cancel", "-transport", "agent", "-instance", webInstance, "notes.txt", "@web:/tmp/"},
		func(stdout, stderr io.Writer) int {
			return copyResult(cpArgs{json: true}, "web", "agent", 0, stdout, stderr)
		})

	// A new VM. Scuro makes its hostname from the label.
	fresh := func(change func(map[string]helperipc.Response)) {
		t.Helper()
		all := maps.Clone(replies)
		all[helperipc.OpStartSaved] = helperipc.Response{VMs: []helperipc.VMInfo{{
			Name: "file-server", Label: "File server", Definition: idOf("FILESERVER"), Instance: idOf("FILESERVERRUN"),
			OwnerUID: ptr(1000), Owner: "user", CID: 1004, PID: 4545, Image: "debian", Release: 3, Started: exampleTime, State: helperipc.StateRunning,
			Health: helperipc.HealthStarting, Channel: "waiting", TPM: helperipc.TPMWaiting, Spec: &helperipc.VMSpec{VCPUs: 1, MemoryMiB: 512, Routes: 1}}}}
		created := *plan
		created.Name, created.DriverVolume, created.ImportedDiskSize, created.VaultMiB, created.ExistingVaultMiB = "file-server", "", 0, 0, 0
		all[helperipc.OpStartPlan] = helperipc.Response{StartPlan: &created}
		if change != nil {
			change(all)
		}
		x.answers(t, all)
	}
	fresh(nil)
	x.run(t, "create-dry-run", 0, "create", "-json", "-from", webFile, "-image", "debian", "-start", "-dry-run", "-hostname", "file-server", "--", "File server")
	x.run(t, "create", 0, "create", "-json", "-from", webFile, "-image", "debian", "-hostname", "file-server", "--", "File server")
	x.run(t, "create-start", 0, "create", "-json", "-from", webFile, "-image", "debian", "-start", "-hostname", "file-server", "--", "File server")
	x.run(t, "create-invalid", 1, "create", "-json", "-from", webFile, "-image", "debian", "-start", "-hostname", "Not a hostname", "--", "File server")

	fresh(func(all map[string]helperipc.Response) {
		copied := *all[helperipc.OpStartPlan].StartPlan
		copied.Name = "database-copy"
		all[helperipc.OpHostname] = helperipc.Response{Hostname: "database-copy"}
		all[helperipc.OpStartPlan] = helperipc.Response{StartPlan: &copied}
	})
	x.run(t, "clone-dry-run", 0, "clone", "-dry-run", "-json", "-definition", dbDefinition, "--", "@db", "Database copy")
	x.run(t, "clone", 0, "clone", "-json", "-definition", dbDefinition, "-base", hexOf("e"), "-hostname", "database-copy", "--", "@db", "Database copy")

	fresh(func(all map[string]helperipc.Response) {
		all[helperipc.OpStartSaved] = helperipc.Response{Error: "the image debian is not valid"}
	})
	x.run(t, "create-start-failed", 1, "create", "-json", "-from", webFile, "-image", "debian", "-start", "-hostname", "file-server", "--", "File server")

	fresh(func(all map[string]helperipc.Response) {
		short := *all[helperipc.OpStartPlan].StartPlan
		short.Capacity.Problems = []string{"The host has 512 MiB of free memory. This VM needs 1024 MiB"}
		all[helperipc.OpStartPlan] = helperipc.Response{StartPlan: &short}
	})
	x.run(t, "create-dry-run-short", 1, "create", "-json", "-from", webFile, "-image", "debian", "-start", "-dry-run", "-hostname", "file-server", "--", "File server")

	plan.Capacity.Problems = []string{"The host has 512 MiB of free memory. This VM needs 1024 MiB"}
	x.answers(t, replies)
	x.run(t, "start-dry-run-short", 1, "start", "-dry-run", "-json", "-instance", dbLastInstance, "@db")
}

func exampleLimits() *helperipc.HostLimits {
	return &helperipc.HostLimits{VCPULimit: 12, MemoryMiBLimit: 16384, VCPUsAllocated: 6, MemoryMiBAllocated: 6144, VMs: 3}
}

func exampleCapacity() fit.Assessment {
	return fit.Assessment{GuestMemoryMiB: 1024, QEMUOverheadMiB: 128, AvailableMemoryKiB: 8 << 20, Problems: []string{},
		Filesystems: []fit.Filesystem{{Measured: true, FreeBytes: 100 << 30, RequiredBytes: 1 << 30, ReserveBytes: 1 << 30,
			Disks: []fit.Disk{{Dir: "/var/lib/scuro/scratch", Bytes: 1 << 30, What: "scratch disk"}}}}}
}

// policies are the commands that read, check and replace a policy.
func (x *examples) policies(t *testing.T) {
	dir := home(t)
	full := x.policyFile(t, "full")
	folder := filepath.Join(dir, ".config/scuro/policies")
	if err := os.MkdirAll(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"web.json": full, "gpu.json": x.policyFile(t, "gpu"), "disk.json": x.policyFile(t, "disk"), "broken.json": `{"version": 1, "name": "web"}`} {
		writeProjectFile(t, filepath.Join(folder, name), text)
	}
	file := func(name string) string { return filepath.Join(folder, name) }
	apply := &helperipc.ApplyResult{Live: true, Changes: []string{"+ egress to example.com:443 (full)", "- route to db:5432"}, Hash: "sha256:" + hexOf("1"),
		SavedDiffers: true, SavedChanges: []string{"+ egress to example.com:443 (full)"}, Base: "running " + hexOf("3")}
	x.note(reflect.ValueOf(helperipc.ApplyResult{RequiresStop: true, Closed: 2, SaveFailed: true, SavedOnlyRemoves: true, OnlyRemoves: true}))
	x.answers(t, map[string]helperipc.Response{
		helperipc.OpPolicies: {Policies: []helperipc.VMPolicy{{Name: "web", Running: true, Text: full, Base: "b", SavedDiffers: true, SavedText: full, SavedBase: "s"}}},
		helperipc.OpApply:    {Apply: apply},
		helperipc.OpAllowRead: {Apply: &helperipc.ApplyResult{Live: true, Changes: []string{"+ egress to files.example.org:443 (read-only)"}, Hash: "sha256:" + hexOf("1"),
			SavedDiffers: true, LiveOnly: true, Base: "running " + hexOf("3")}},
	})
	x.run(t, "policy-check", 0, "policy", "check", "-json", file("web.json"))
	x.run(t, "policy-check-invalid", 1, "policy", "check", "-json", file("broken.json"))
	x.run(t, "policy-show-gpu", 0, "policy", "show", "-json", file("gpu.json"))
	x.run(t, "policy-show-disk", 0, "policy", "show", "-json", file("disk.json"))
	x.run(t, "policy-show-vm", 0, "policy", "show", "-json", "@web")
	x.run(t, "policy-save", 0, "policy", "save", "-json", "@web", filepath.Join(dir, "web.json"))
	base := x.run(t, "policy-apply-dry-run", 0, "policy", "apply", "-dry-run", "-json", "@web", file("web.json"))
	x.run(t, "policy-apply", 0, "policy", "apply", "-y", "-json", "-base", base, "@web", file("web.json"))
	base = x.run(t, "policy-allow-read-dry-run", 0, "policy", "apply", "-dry-run", "-json", "-instance", webInstance, "-allow-read", "files.example.org:443", "@web")
	x.run(t, "policy-allow-read", 0, "policy", "apply", "-y", "-json", "-instance", webInstance, "-base", base, "-allow-read", "files.example.org:443", "@web")

	x.answers(t, map[string]helperipc.Response{helperipc.OpApply: {Error: "the resources of a running VM cannot change", Apply: &helperipc.ApplyResult{RequiresStop: true}}})
	x.run(t, "policy-apply-stop-first", 1, "policy", "apply", "-dry-run", "-json", "@web", file("web.json"))
}

// policyFile reads a policy of testdata/json/policies. Together they set
// every field that a policy has.
func (x *examples) policyFile(t *testing.T, name string) string {
	t.Helper()
	text := readProjectFile(t, filepath.Join(testDir, "testdata/json/policies", name+".json"))
	p, err := policy.Parse([]byte(text))
	if err != nil {
		t.Fatal(name, err)
	}
	x.note(reflect.ValueOf(p))
	return text
}

// projects are the commands that change a project, on a real daemon with the
// stopped VMs web, api and db.
func (x *examples) projects(t *testing.T) {
	projectDaemon(t)
	dir := os.Getenv("HOME")
	exampleRoots[dir] = exampleHome
	t.Cleanup(func() { delete(exampleRoots, dir) })
	folder, err := app.PersonalProjects()
	if err != nil {
		t.Fatal(err)
	}
	site := filepath.Join(folder, "site", app.ProjectFile)
	x.run(t, "project-ls-empty", 0, "project", "ls", "-json")
	x.run(t, "project-create", 0, "project", "create", "-json", "site")
	x.run(t, "project-create-taken", 1, "project", "create", "-json", "site")
	x.run(t, "project-ls-created", 0, "project", "ls", "-json")

	// change reviews a change and then makes it.
	change := func(op string, options []string, operands ...string) {
		t.Helper()
		args := func(options ...string) []string {
			return slices.Concat([]string{"project", op, "-json"}, options, []string{site}, operands)
		}
		base := x.run(t, "project-"+op+"-dry-run", 0, args("-dry-run")...)
		x.run(t, "project-"+op, 0, args(append(options, "-base", base)...)...)
	}
	x.run(t, "project-add-changed", 1, "project", "add", "-json", "-base", hexOf("e"), site, "@web")
	change("add", nil, "@web")
	projectRun(t, 0, "add", site, "@api")
	projectRun(t, 0, "add", site, "@db")
	x.run(t, "project-ls", 0, "project", "ls", "-json")
	change("connect", nil, "@web", "@db", "5432")
	change("disconnect", nil, "@web", "@db", "5432")

	// A policy that was changed elsewhere no longer matches the project.
	if rc := run([]string{"policy", "apply", "-y", "@db", accessFile(t, "db-host")}, io.Discard, io.Discard); rc != 0 {
		t.Fatal("policy apply", rc)
	}
	x.run(t, "project-ls-review", 0, "project", "ls", "-json")
	change("accept", nil)
	change("remove", []string{"-y"}, "@api")
	change("delete", []string{"-y"})

	projectRun(t, 0, "create", "site")
	x.run(t, "project-rename", 0, "project", "rename", "-json", site, "moved")
	if err := os.MkdirAll(filepath.Join(folder, "broken"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeProjectFile(t, filepath.Join(folder, "broken", app.ProjectFile), "{")
	x.run(t, "project-ls-broken", 0, "project", "ls", "-json")

	// A project can have policy files as members too.
	files := filepath.Join(folder, "broken", app.ProjectFile)
	writeProjectFile(t, files, `{"version": 1, "members": [{"name": "web", "file": "web.json"}, {"name": "gone", "file": "gone.json"}, {"name": "db"}],
	  "routes": [{"from": "web", "to": "db", "port": 5432}, {"from": "gone", "to": "db", "port": 5432}], "host_exec": []}`)
	writeProjectFile(t, filepath.Join(folder, "broken", "web.json"), readProjectFile(t, accessFile(t, "web-direct")))
	x.run(t, "project-ls-files", 0, "project", "ls", "-json")
}
