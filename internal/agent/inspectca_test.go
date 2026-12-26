package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"scuro/internal/proto"
)

func testCA(t *testing.T, isCA bool) []byte {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: isCA, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestInstallInspectCA(t *testing.T) {
	TrustEnv = nil
	t.Cleanup(func() { TrustEnv = nil })
	dir := t.TempDir()
	sys := filepath.Join(t.TempDir(), "sys.pem")
	os.WriteFile(sys, []byte("SYSTEM"), 0o644) // without a line break at the end
	ca := testCA(t, true)
	if err := InstallInspectCA(ca, dir, sys); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, trustBundleName))
	if !strings.HasPrefix(string(b), "SYSTEM\n") || !strings.HasSuffix(string(b), string(ca)) {
		t.Errorf("bundle is not system roots plus the CA: %q", b)
	}
	if fi, _ := os.Stat(filepath.Join(dir, trustBundleName)); fi.Mode().Perm() != 0o644 {
		t.Errorf("bundle mode %v", fi.Mode())
	}
	env := strings.Join(TrustEnv, " ")
	for _, k := range []string{"SSL_CERT_FILE=", "REQUESTS_CA_BUNDLE=", "CURL_CA_BUNDLE=", "GIT_SSL_CAINFO=", "CARGO_HTTP_CAINFO=", "NODE_EXTRA_CA_CERTS="} {
		if !strings.Contains(env, k) {
			t.Errorf("missing %s", k)
		}
	}
}

func TestReadLimitedWantsAFile(t *testing.T) {
	dir := t.TempDir()
	pipe, file, link := filepath.Join(dir, "pipe"), filepath.Join(dir, "file"), filepath.Join(dir, "link")
	if err := syscall.Mkfifo(pipe, 0o644); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(file, []byte("1234"), 0o644)
	os.Symlink(file, link)
	for _, p := range []string{pipe, "/dev/zero", dir, filepath.Join(dir, "none")} {
		if _, err := readLimited(p, 4); err == nil {
			t.Errorf("read %s", p)
		}
	}
	if b, err := readLimited(link, 4); err != nil || string(b) != "1234" {
		t.Errorf("%q, %v", b, err)
	}
	if _, err := readLimited(file, 3); err == nil {
		t.Error("read more than the limit")
	}
}

func TestInstallInspectCARejects(t *testing.T) {
	TrustEnv = nil
	t.Cleanup(func() { TrustEnv = nil })
	for name, in := range map[string][]byte{
		"empty":     nil,
		"not a ca":  testCA(t, false),
		"two certs": append(testCA(t, true), testCA(t, true)...),
		"garbage":   []byte("hello"),
	} {
		if err := InstallInspectCA(in, t.TempDir(), "/nonexistent"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if len(TrustEnv) != 0 {
		t.Error("trust env set after a failure")
	}
}

func TestFetchInspectCA(t *testing.T) {
	for _, c := range []struct {
		code    string
		wantErr bool
	}{{proto.CodeOK, false}, {proto.CodeDenied, true}} {
		a, b := net.Pipe()
		go func() {
			var req proto.ConnectRequest
			if proto.Read(b, proto.TypeConnectRequest, &req) == nil && req.CA {
				proto.Write(b, proto.TypeCAReply, proto.CAReply{Code: c.code, PEM: "PEM"})
			}
			b.Close()
		}()
		pem, _, _, err := FetchInspectCA(func() (net.Conn, error) { return a, nil })
		if (err != nil) != c.wantErr || (err == nil && string(pem) != "PEM") {
			t.Errorf("%s: %q %v", c.code, pem, err)
		}
	}
}

func TestParseSecretEnv(t *testing.T) {
	if got, err := parseSecretEnv([]string{"GH_TOKEN=scuro-abc", "API_KEY=scuro-def"}); err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"NOEQUALS", "=x", "A B=x", "1A=x", "A=x\ny", "A=x\x00"} {
		if _, err := parseSecretEnv([]string{bad}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
