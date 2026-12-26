package agent

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"scuro/internal/systemlist"
)

func TestWorkloadRootVault(t *testing.T) {
	ok := &Workload{Root: RootVault, Argv: []string{"/usr/sbin/sshd", "-D"}}
	if err := ok.validate(); err != nil {
		t.Fatalf("root in the vault refused: %v", err)
	}
	if !ok.MachineRoot() {
		t.Fatal("MachineRoot false")
	}
	for name, w := range map[string]*Workload{
		"vault with a user":     {Root: RootVault, Argv: []string{"/bin/sh"}, UID: 1000, GID: 1000},
		"vault writable paths":  {Root: RootVault, Argv: []string{"/bin/sh"}, WritablePaths: []string{"/var/lib/x"}},
		"unknown root":          {Root: "scratch", Argv: []string{"/bin/sh"}, UID: 1000, GID: 1000},
		"root without the mode": {Argv: []string{"/bin/sh"}},
	} {
		if err := w.validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

const testPackages = `Package: base-files
Version: 13.8
Description: Debian base system miscellaneous files
 This package contains the basic filesystem hierarchy.
Filename: pool/main/b/base-files/base-files_13.8_amd64.deb
Size: 5
SHA256: %s

Package: login
Version: 1:4.17.4-2
Filename: pool/main/s/shadow/login_4.17.4-2_amd64.deb
Size: 6
SHA256: %s

Package: unrelated
Version: 1
Filename: pool/main/u/unrelated/unrelated_1_all.deb
Size: 1
SHA256: 0000000000000000000000000000000000000000000000000000000000000000
`

func sum(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func seedTar(t *testing.T, files map[string]string) []byte {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	tw.WriteHeader(&tar.Header{Name: "debootstrap/", Typeflag: tar.TypeDir, Mode: 0o755})
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	tw.Close()
	return b.Bytes()
}

func testPlan(t *testing.T) []systemlist.Package {
	idx, err := systemlist.ParsePackages(strings.NewReader(fmt.Sprintf(testPackages, sum("files"), sum("login!"))))
	if err != nil {
		t.Fatal(err)
	}
	if idx["login"].Version != "1:4.17.4-2" || idx["base-files"].Size != 5 || len(idx) != 3 {
		t.Fatalf("index %+v", idx)
	}
	paths, err := systemlist.SeedPaths(bytes.NewReader(seedTar(t, map[string]string{
		"debootstrap/debpaths": "base-files /var/cache/apt/archives/base-files_13.8_amd64.deb\nlogin /var/cache/apt/archives/login_1%3a4.17.4-2_amd64.deb\n",
		"debootstrap/suite":    "trixie\n",
	})))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := systemlist.Plan(paths, idx)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan) != 2 || plan[0].Name != "base-files" || plan[1].Dest != "/var/cache/apt/archives/login_1%3a4.17.4-2_amd64.deb" {
		t.Fatalf("plan %+v", plan)
	}
	return plan
}

// A software source served over TLS, reached through an Upstream the way the
// router would be.
func testSource(t *testing.T, files map[string]string) (string, Upstream, []byte, *atomic.Int32) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		body, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	up := func(host string, port int) (net.Conn, error) {
		if host != "mirror.test" || port != 443 {
			return nil, fmt.Errorf("unexpected destination %s:%d", host, port)
		}
		return net.Dial("tcp", addr)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	return "https://mirror.test/debian", up, ca, &hits
}

func TestFetchPackagesChecksEachFile(t *testing.T) {
	plan := testPlan(t)
	src, up, ca, _ := testSource(t, map[string]string{
		"/debian/pool/main/b/base-files/base-files_13.8_amd64.deb": "files",
		"/debian/pool/main/s/shadow/login_4.17.4-2_amd64.deb":      "login!",
	})
	// httptest's certificate names example.com; the client must check names,
	// so serve it under that name.
	src = strings.Replace(src, "mirror.test", "example.com", 1)
	up2 := func(host string, port int) (net.Conn, error) { return up("mirror.test", port) }
	c, err := systemClient(up2, ca)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, debCacheDir), 0o755)
	if err := fetchPackages(context.Background(), c, []string{src}, plan, root); err != nil {
		t.Fatal(err)
	}
	for _, p := range plan {
		if _, err := os.Stat(filepath.Join(root, p.Dest)); err != nil {
			t.Errorf("%s not downloaded: %v", p.Name, err)
		}
	}
}

func TestFetchPackagesRefusesWrongCopies(t *testing.T) {
	fetchRetryWaits = []time.Duration{0}
	defer func() { fetchRetryWaits = []time.Duration{3 * time.Second, 10 * time.Second, 0} }()
	plan := testPlan(t)
	for name, body := range map[string]string{"changed": "login?", "longer": "login!!", "shorter": "login"} {
		_, up, ca, _ := testSource(t, map[string]string{
			"/debian/pool/main/b/base-files/base-files_13.8_amd64.deb": "files",
			"/debian/pool/main/s/shadow/login_4.17.4-2_amd64.deb":      body,
		})
		up2 := func(host string, port int) (net.Conn, error) { return up("mirror.test", port) }
		c, _ := systemClient(up2, ca)
		root := t.TempDir()
		os.MkdirAll(filepath.Join(root, debCacheDir), 0o755)
		err := fetchPackages(context.Background(), c, []string{"https://example.com/debian"}, plan, root)
		if err == nil {
			t.Errorf("%s copy accepted", name)
		}
		if _, err := os.Stat(filepath.Join(root, plan[1].Dest)); err == nil {
			t.Errorf("%s copy kept", name)
		}
		ents, _ := os.ReadDir(filepath.Join(root, debCacheDir))
		for _, e := range ents {
			if strings.HasSuffix(e.Name(), ".part") {
				t.Errorf("%s: partial file %s left", name, e.Name())
			}
		}
	}
}

func TestFetchPackagesFallsBackToTheNextSource(t *testing.T) {
	plan := testPlan(t)
	_, up, ca, _ := testSource(t, map[string]string{
		"/snapshot/pool/main/b/base-files/base-files_13.8_amd64.deb": "files",
		"/snapshot/pool/main/s/shadow/login_4.17.4-2_amd64.deb":      "login!",
		"/debian/pool/main/b/base-files/base-files_13.8_amd64.deb":   "files",
		"/debian/pool/main/s/shadow/login_4.17.4-2_amd64.deb":        "newer",
	})
	up2 := func(host string, port int) (net.Conn, error) { return up("mirror.test", port) }
	c, _ := systemClient(up2, ca)
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, debCacheDir), 0o755)
	err := fetchPackages(context.Background(), c, []string{"https://example.com/debian", "https://example.com/snapshot"}, plan, root)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(root, plan[1].Dest))
	if string(b) != "login!" {
		t.Fatalf("kept %q", b)
	}
}

// otherCA is a CA certificate the test server's certificate is not from.
func otherCA(t *testing.T) []byte {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "other"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestSystemClientChecksCertificates(t *testing.T) {
	_, up, _, hits := testSource(t, map[string]string{"/debian/x.deb": "x"})
	up2 := func(host string, port int) (net.Conn, error) { return up("mirror.test", port) }
	c, err := systemClient(up2, otherCA(t))
	if err != nil {
		t.Fatal(err)
	}
	p := systemlist.Package{Name: "x", Filename: "x.deb", Size: 1, SHA256: sum("x")}
	if err := fetchFrom(context.Background(), c, "https://example.com/debian", p, filepath.Join(t.TempDir(), "x.deb")); err == nil {
		t.Fatal("a server the bundle does not trust was used")
	}
	if hits.Load() != 0 {
		t.Fatal("request reached an untrusted server")
	}
	if _, err := systemClient(up2, []byte("no certificates")); err == nil {
		t.Fatal("empty bundle accepted")
	}
}
