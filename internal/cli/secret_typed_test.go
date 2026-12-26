package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"scuro/internal/app"
	"scuro/internal/credential"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/proto"
)

// Exercise actual CLI framing and daemon operation handlers over a private Unix
// socket. Installed service/TPM integration remains an operator-host check.
func typedSecretBackend(t *testing.T) *daemon.Daemon {
	t.Helper()
	dir := t.TempDir()
	store, err := daemon.OpenSecrets(filepath.Join(dir, "store"))
	if err != nil {
		t.Fatal(err)
	}
	d := &daemon.Daemon{Secrets: store, VMs: daemon.NewRegistry(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	l, err := net.Listen("unix", filepath.Join(dir, "cli.sock"))
	if err != nil {
		t.Fatal(err)
	}
	oldSocket, oldInput := app.DaemonSocket, app.SecretInput
	app.DaemonSocket = l.Addr().String()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			var req helperipc.Request
			if proto.ReadMax(conn, daemon.TypeRequest, &req, helperipc.MaxFrame) == nil {
				proto.WriteMax(conn, daemon.TypeResponse, d.DoAs(os.Getuid(), req), helperipc.MaxFrame)
			}
			conn.Close()
		}
	}()
	t.Cleanup(func() { l.Close(); <-done; app.DaemonSocket, app.SecretInput = oldSocket, oldInput })
	return d
}

func secretInvocation(args []string, input string) (int, string, string) {
	app.SecretInput = strings.NewReader(input)
	var out, errb bytes.Buffer
	code := SecretCmd(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestTypedSecretCLIAndMetadataContract(t *testing.T) {
	d := typedSecretBackend(t)
	code, _, errb := secretInvocation([]string{"set", "api", "-type", "api_key"}, "DUMMY-ONE\n")
	if code != 0 {
		t.Fatal(errb)
	}
	got, err := d.Secrets.ResolveHeader("api", os.Getuid(), credential.APIKey)
	if err != nil || got != "DUMMY-ONE" {
		t.Fatal("CLI did not store typed API key", err)
	}
	code, out, errb := secretInvocation([]string{"ls", "-typed", "-json"}, "")
	if code != 0 {
		t.Fatal(errb)
	}
	var list struct {
		Schema  int                         `json:"schema_version"`
		Secrets []helperipc.TypedSecretInfo `json:"secrets"`
		Locked  *bool                       `json:"locked"`
	}
	if json.Unmarshal([]byte(out), &list) != nil || list.Schema != listSchemaVersion || list.Locked == nil || *list.Locked ||
		len(list.Secrets) != 1 || list.Secrets[0].Type != credential.APIKey || list.Secrets[0].Revision != 1 {
		t.Fatal("invalid metadata JSON")
	}
	if strings.Contains(out, "DUMMY") {
		t.Fatal("metadata disclosed credential")
	}
	code, _, _ = secretInvocation([]string{"set", "api"}, "DUMMY-GENERAL-WRITE")
	if code == 0 {
		t.Fatal("a plain set replaced a typed API key")
	}
	if code, _, errb = secretInvocation([]string{"set", "api", "-type", "api_key", "-if-revision", "1"}, "DUMMY-TWO"); code != 0 {
		t.Fatal(errb)
	}
	if code, _, _ = secretInvocation([]string{"set", "api", "-type", "api_key", "-if-revision", "1"}, "DUMMY-STALE"); code == 0 {
		t.Fatal("stale CLI revision accepted")
	}
	got, _ = d.Secrets.Get("api", os.Getuid())
	if got != "DUMMY-TWO" {
		t.Fatal("failed write altered value")
	}
	// A plain set stores one General value.
	if code, _, errb = secretInvocation([]string{"set", "plain"}, "  DUMMY-PLAIN  "); code != 0 {
		t.Fatal(errb)
	}
	got, err = d.Secrets.ResolveHeader("plain", os.Getuid(), credential.Opaque)
	if err != nil || got != "  DUMMY-PLAIN  " {
		t.Fatal("plain set did not store a General value", err)
	}
	if code, _, _ = secretInvocation([]string{"upgrade", "plain", "-type", "api_key"}, ""); code == 0 {
		t.Fatal("secret upgrade still exists")
	}
	if code, out, errb = secretInvocation([]string{"ls"}, ""); code != 0 || strings.Contains(out, "DUMMY") {
		t.Fatal("secret ls broken", errb)
	}
	// One list: the plain form shows types, and -typed still works.
	for _, head := range []string{"NAME", "TYPE", "SIZE", "OWNER", "VERSION", "PROTECTION", "API key", "General"} {
		if !strings.Contains(out, head) {
			t.Fatalf("secret ls lacks %q:\n%s", head, out)
		}
	}
	if code, same, _ := secretInvocation([]string{"ls", "-typed"}, ""); code != 0 || same != out {
		t.Fatal("secret ls -typed differs from secret ls")
	}
}

func TestTypedSecretCLIExactFilesAndSanitizedRefusals(t *testing.T) {
	d := typedSecretBackend(t)
	dir := t.TempDir()
	raw := filepath.Join(dir, "token")
	os.WriteFile(raw, []byte("  DUMMY-EXACT  "), 0o600)
	if code, _, errb := secretInvocation([]string{"set", "file", "-type", "api_key", "-file", raw}, ""); code != 0 {
		t.Fatal(errb)
	}
	got, _ := d.Secrets.Get("file", os.Getuid())
	if got != "  DUMMY-EXACT  " {
		t.Fatal("file bytes trimmed")
	}
	valid := `{"schema":1,"type":"api_key","fields":{"value":"DUMMY-JSON"}}`
	if code, _, errb := secretInvocation([]string{"set", "json", "-json", "-"}, valid); code != 0 {
		t.Fatal(errb)
	}
	got, _ = d.Secrets.Get("json", os.Getuid())
	if got != "DUMMY-JSON" {
		t.Fatal("JSON input lost payload")
	}
	for _, args := range [][]string{
		{"set", "bad", "-type", "api_key", "DUMMY-ARGV"},
		{"set", "bad", "-DUMMY-ARGV"},
		{"set", "bad", "-type", "ssh_key"},
		{"set", "bad", "-type", "api_key", "-json", "-"},
	} {
		code, out, errb := secretInvocation(args, "DUMMY-INPUT")
		if code != 2 || strings.Contains(out+errb, "DUMMY") {
			t.Fatal("CLI accepted/disclosed bad input")
		}
	}
	badJSON := strings.Replace(valid, `"value":`, `"DUMMY-PRIVATE-FIELD":`, 1)
	code, out, errb := secretInvocation([]string{"set", "bad", "-json", "-"}, badJSON)
	if code == 0 || strings.Contains(out+errb, "DUMMY") {
		t.Fatal("malformed JSON disclosed input")
	}
	// One final line break is dropped, as it is from standard input. Nothing else is.
	for _, c := range []struct{ in, want string }{{"DUMMY-LF\n", "DUMMY-LF"}, {"DUMMY-CRLF\r\n", "DUMMY-CRLF"}, {" DUMMY-SPACE \n", " DUMMY-SPACE "}} {
		os.WriteFile(raw, []byte(c.in), 0o600)
		if code, _, errb := secretInvocation([]string{"set", "trim", "-type", "api_key", "-file", raw}, ""); code != 0 {
			t.Fatalf("%q refused: %s", c.in, errb)
		}
		if got, _ := d.Secrets.Get("trim", os.Getuid()); got != c.want {
			t.Fatalf("%q stored as %q, want %q", c.in, got, c.want)
		}
	}
	os.WriteFile(raw, []byte("DUMMY-INNER\nDUMMY-LINE\n"), 0o600)
	if code, _, _ := secretInvocation([]string{"set", "bad", "-type", "api_key", "-file", raw}, ""); code == 0 {
		t.Fatal("a value with a line break inside was accepted for a header")
	}
	os.WriteFile(raw, []byte("\r\n"), 0o600)
	if code, _, _ := secretInvocation([]string{"set", "bad", "-type", "api_key", "-file", raw}, ""); code == 0 {
		t.Fatal("a file with only a line break was accepted")
	}
	link := filepath.Join(dir, "link")
	os.Symlink(raw, link)
	if _, err := readCredentialFile(link, credential.MaxScalarBytes); err == nil {
		t.Fatal("symlink imported")
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readCredentialFile(fifo, credential.MaxScalarBytes); err == nil {
		t.Fatal("FIFO imported")
	}
	os.WriteFile(raw, bytes.Repeat([]byte("x"), credential.MaxScalarBytes+1), 0o600)
	if _, err := readCredentialFile(raw, credential.MaxScalarBytes); err == nil {
		t.Fatal("oversized file imported")
	}
	if _, err := d.Secrets.Get("bad", os.Getuid()); err == nil {
		t.Fatal("refused input left a record")
	}
}

func TestSecretListShowsALockedStore(t *testing.T) {
	var out bytes.Buffer
	writeSecrets(&out, []helperipc.TypedSecretInfo{{SecretInfo: helperipc.SecretInfo{Name: "gh", Sealed: true, Locked: true}}})
	if !strings.Contains(out.String(), "Locked") || strings.Contains(out.String(), "Encrypted") {
		t.Fatalf("a locked secret is listed as %q", out.String())
	}
	var warn bytes.Buffer
	secretsLockedNotice(&warn)
	if !strings.Contains(warn.String(), "Warning: The secret store is locked") || !strings.Contains(warn.String(), "sudo scuro secret reset") {
		t.Fatalf("notice: %q", warn.String())
	}
}
