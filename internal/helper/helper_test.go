package helper

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"scuro/internal/arch"
	"scuro/internal/channelkey"
	"scuro/internal/chansec"
	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
	"scuro/internal/policy"
	"scuro/internal/proto"
	"scuro/internal/strictjson"
	"scuro/internal/vm"
)

func testServer(t *testing.T) *Server {
	dir := t.TempDir()
	cfg := Config{
		TrustCallerOwnedFiles: true,
		Socket:                filepath.Join(dir, "helper.sock"), DaemonUID: 4242, QEMU: "/usr/bin/qemu-system-x86_64",
		ImagesDir: filepath.Join(dir, "images"), MinReleaseDir: filepath.Join(dir, "min-release"), VRAMDirtyDir: filepath.Join(dir, "vram-dirty"), StateDir: filepath.Join(dir, "state"), RunDir: filepath.Join(dir, "run"),
		LogDir: filepath.Join(dir, "log"), UIDBase: 64000, KVMGid: 108, MaxVMs: 1, CIDBase: 1000,
		Sysfs: "/nonexistent", CgroupRoot: dir, DevVFIO: filepath.Join(dir, "vfio"),
	}
	return newServer(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), dir)
}

const cpuPolicy = `{"version":1,"name":"demo","image":{"min_tier":"native"},
 "resources":{"vcpus":1,"memory_mib":64},"gpu":{"mode":"none"},"network":{}}`

func TestDoRejects(t *testing.T) {
	s := testServer(t)
	cases := map[string]helperipc.Request{
		"unknown op":         {Op: "exec"},
		"empty op":           {},
		"preflight extra":    {Op: helperipc.OpPreflight, Devices: []string{"0000:01:00.0"}, Name: "x"},
		"preflight none":     {Op: helperipc.OpPreflight},
		"preflight bad addr": {Op: helperipc.OpPreflight, Devices: []string{"../../etc"}},
		"start extra":        {Op: helperipc.OpStart, Policy: cpuPolicy, Image: "base", Devices: []string{"0000:01:00.0"}},
		"start bad policy":   {Op: helperipc.OpStart, Policy: `{"version":1}`, Image: "base"},
		"start image path":   {Op: helperipc.OpStart, Policy: cpuPolicy, Image: "../../etc"},
		"start no image":     {Op: helperipc.OpStart, Policy: cpuPolicy, Image: "missing"},
		"stop unknown":       {Op: helperipc.OpStop, Name: "ghost"},
		"list extra":         {Op: helperipc.OpList, Name: "x"},
		"stop trust key":     {Op: helperipc.OpStop, Name: "x", TrustKey: "AAAA"},
		"start bad key":      {Op: helperipc.OpStart, Policy: cpuPolicy, Image: "base", TrustKey: "AAAA scuro.volumes=x:/data"},
	}
	for name, req := range cases {
		if resp := s.Do(req); resp.Error == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestReserve(t *testing.T) {
	s := testServer(t)
	s.cfg.MaxVMs = 2
	s.slots = make([]bool, 2)
	mk := func(name string, gpus ...string) error {
		doc := strings.Replace(cpuPolicy, `"demo"`, `"`+name+`"`, 1)
		if len(gpus) > 0 {
			doc = strings.Replace(doc, `"gpu":{"mode":"none"}`, `"gpu":{"mode":"vfio","devices":["`+strings.Join(gpus, `","`)+`"]}`, 1)
			doc = strings.Replace(doc, `"memory_mib":64`, `"memory_mib":1024`, 1)
		}
		p, err := parse(doc)
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.reserve(p)
		return err
	}
	if err := mk("a", "0000:01:00.0"); err != nil {
		t.Fatal(err)
	}
	if err := mk("a"); err == nil {
		t.Error("duplicate name reserved")
	}
	if err := mk("b", "0000:01:00.0"); err == nil {
		t.Error("busy GPU reserved twice")
	}
	if err := mk("b"); err != nil {
		t.Fatal(err)
	}
	if err := mk("c"); err == nil {
		t.Error("reserved past MaxVMs")
	}
	if got := s.list(); len(got) != 2 || got[0].CID != 1000 || got[1].CID != 1001 {
		t.Errorf("list: %+v", got)
	}
}

func TestPeerCredRejectsOtherUID(t *testing.T) {
	s := testServer(t) // DaemonUID 4242, test runs as someone else
	if os.Getuid() == 4242 {
		t.Skip("test uid collides")
	}
	l, err := net.Listen("unix", s.cfg.Socket)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err == nil {
			s.handle(c.(*net.UnixConn))
		}
	}()
	c, err := net.Dial("unix", s.cfg.Socket)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	proto.WriteMax(c, helperipc.TypeRequest, helperipc.Request{Op: helperipc.OpList}, helperipc.MaxFrame)
	var resp helperipc.Response
	if err := proto.ReadMax(c, helperipc.TypeResponse, &resp, helperipc.MaxFrame); err == nil {
		t.Fatal("helper answered a connection from the wrong uid")
	}
}

var testKey = func() struct {
	pub  imagesig.PublicKey
	priv *imagesig.PrivateKey
} {
	pubF, privF, err := imagesig.Generate()
	if err != nil {
		panic(err)
	}
	pub, _ := imagesig.ParsePublic(pubF)
	priv, _ := imagesig.ParsePrivate(privF)
	return struct {
		pub  imagesig.PublicKey
		priv *imagesig.PrivateKey
	}{pub, priv}
}()

// kernelHash is the SHA-256 of the one-byte test kernel "k".
const kernelHash = "8254c329a92850f6d539dd376f4816ee2764517da5e0235514af433164480d7a"

// writeImage installs a test image and signs the manifest with testKey.
func writeImage(t *testing.T, dir, manifest string) {
	t.Helper()
	img := filepath.Join(dir, "base")
	os.MkdirAll(img, 0o755)
	os.Chmod(dir, 0o755)
	os.WriteFile(filepath.Join(img, "manifest.json"), []byte(manifest), 0o644)
	os.WriteFile(filepath.Join(img, "manifest.sig"), imagesig.Sign(testKey.priv, "base", []byte(manifest)), 0o644)
	os.WriteFile(filepath.Join(img, "vmlinuz"), []byte("k"), 0o644)
	os.WriteFile(filepath.Join(img, "root.raw"), []byte("r"), 0o644)
}

const goodManifest = `{"version":2,"tier":"native","kernel":"vmlinuz","kernel_sha256":"` + kernelHash + `","root":"root.raw",
 "verity":{"data_blocks":10,"root_hash":"` + "abababababababababababababababababababababababababababababababab" + `","salt":"-"}}`

func TestLoadImage(t *testing.T) {
	keys := []imagesig.PublicKey{testKey.pub}
	load := func(dir string) error { _, err := LoadImage(dir, "base", false, keys); return err }

	dir := t.TempDir()
	writeImage(t, dir, goodManifest)
	if err := load(dir); err != nil {
		t.Fatal(err)
	}
	// Group-writable file.
	os.Chmod(filepath.Join(dir, "base", "root.raw"), 0o664)
	if load(dir) == nil {
		t.Error("group-writable root image accepted")
	}
	os.Chmod(filepath.Join(dir, "base", "root.raw"), 0o644)
	// Symlinked kernel.
	os.Remove(filepath.Join(dir, "base", "vmlinuz"))
	os.Symlink("/etc/passwd", filepath.Join(dir, "base", "vmlinuz"))
	if load(dir) == nil {
		t.Error("symlinked kernel accepted")
	}
	// Programs for ARM run only on an x86-64 computer.
	arm := strings.Replace(goodManifest, `"version":2,`, `"version":2,"programs":"arm64",`, 1)
	restore := arch.SetHost("amd64")
	d := t.TempDir()
	writeImage(t, d, arm)
	if img, err := LoadImage(d, "base", false, keys); err != nil || img.Programs != "arm64" {
		t.Errorf("programs for ARM: %+v, %v", img, err)
	}
	arch.SetHost("arm64")
	writeImage(t, d, strings.Replace(arm, `"version":2,`, `"version":2,"architecture":"arm64",`, 1))
	if err := load(d); err == nil || !strings.Contains(err.Error(), "cannot run programs") {
		t.Errorf("translated programs on an ARM computer: %v", err)
	}
	restore()
	// Signed, but bad content.
	for name, m := range map[string]string{
		"traversal":           strings.Replace(goodManifest, `"root.raw"`, `"../../x"`, 1),
		"unknown field":       strings.Replace(goodManifest, `"version":2,`, `"version":2,"extra":1,`, 1),
		"version 1":           strings.Replace(goodManifest, `"version":2,`, `"version":1,`, 1),
		"later version":       strings.Replace(goodManifest, `"version":2,"tier":"native"`, `"version":4,"tier":["native"]`, 1),
		"no kernel sum":       strings.Replace(goodManifest, kernelHash, "", 1),
		"unknown programs":    strings.Replace(goodManifest, `"version":2,`, `"version":2,"programs":"riscv64",`, 1),
		"programs of OCI":     strings.Replace(arm, `"tier":"native"`, `"tier":"oci"`, 1),
		"invalid agent":       strings.Replace(goodManifest, `"version":2,`, `"version":2,"agent_sha256":"not-hex",`, 1),
		"invalid inventory":   strings.Replace(goodManifest, `"version":2,`, `"version":2,"inventory_sha256":"not-hex",`, 1),
		"OCI inventory claim": strings.Replace(strings.Replace(goodManifest, `"version":2,`, `"version":2,"inventory_sha256":"`+strings.Repeat("ab", 32)+`",`, 1), `"tier":"native"`, `"tier":"oci"`, 1),
	} {
		d := t.TempDir()
		writeImage(t, d, m)
		if err := load(d); err == nil || strictjson.IsNewer(err) != (name == "unknown field" || name == "later version") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestLoadImageSignature(t *testing.T) {
	keys := []imagesig.PublicKey{testKey.pub}
	fresh := func() string { d := t.TempDir(); writeImage(t, d, goodManifest); return d }
	path := func(d, f string) string { return filepath.Join(d, "base", f) }

	// Manifest edited after signing (same length, other verity hash).
	d := fresh()
	os.WriteFile(path(d, "manifest.json"), []byte(strings.Replace(goodManifest, "abab", "cdcd", 1)), 0o644)
	if _, err := LoadImage(d, "base", false, keys); err == nil {
		t.Error("edited manifest accepted")
	}
	// Kernel swapped.
	d = fresh()
	os.WriteFile(path(d, "vmlinuz"), []byte("x"), 0o644)
	if _, err := LoadImage(d, "base", false, keys); err == nil || !strings.Contains(err.Error(), "kernel does not match") {
		t.Errorf("swapped kernel: %v", err)
	}
	// No signature.
	d = fresh()
	os.Remove(path(d, "manifest.sig"))
	if _, err := LoadImage(d, "base", false, keys); err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Errorf("unsigned image: %v", err)
	}
	// Signed by a key the helper does not trust.
	d = fresh()
	pubF, _, _ := imagesig.Generate()
	other, _ := imagesig.ParsePublic(pubF)
	if _, err := LoadImage(d, "base", false, []imagesig.PublicKey{other}); err == nil {
		t.Error("untrusted key accepted")
	}
	// No keys at all.
	if _, err := LoadImage(d, "base", false, nil); err == nil {
		t.Error("accepted with no trusted keys")
	}
	// Valid signature for another image name.
	d = fresh()
	os.WriteFile(path(d, "manifest.sig"), imagesig.Sign(testKey.priv, "gpu", []byte(goodManifest)), 0o644)
	if _, err := LoadImage(d, "base", false, keys); err == nil {
		t.Error("signature for another image accepted")
	}
}

func TestLoadTrustedKeys(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	if _, err := LoadTrustedKeys(dir, false); err == nil {
		t.Error("empty key directory accepted")
	}
	pubF, _, _ := imagesig.Generate()
	os.WriteFile(filepath.Join(dir, "alex.pub"), pubF, 0o644)
	if keys, err := LoadTrustedKeys(dir, false); err != nil || len(keys) != 1 {
		t.Fatalf("got %v %v", keys, err)
	}
	os.Chmod(filepath.Join(dir, "alex.pub"), 0o666)
	if _, err := LoadTrustedKeys(dir, false); err == nil {
		t.Error("world-writable key accepted")
	}
}

func parse(doc string) (*policy.Policy, error) { return policy.Parse([]byte(doc)) }

func TestConsoleTail(t *testing.T) {
	s := testServer(t)
	os.MkdirAll(s.cfg.LogDir, 0o711)
	var b strings.Builder
	for i := 1; i <= 100; i++ {
		fmt.Fprintf(&b, "line %d\r\n", i)
	}
	esc, bel := string(rune(27)), string(rune(7))
	b.WriteString("evil " + esc + "]0;pwned" + bel + " " + esc + "[2J end\n")
	os.WriteFile(filepath.Join(s.cfg.LogDir, "demo.console"), []byte(b.String()), 0o600)

	resp := s.Do(helperipc.Request{Op: helperipc.OpLogs, Name: "demo", Lines: 3})
	if resp.Error != "" {
		t.Fatal(resp.Error)
	}
	want := "line 99\nline 100\nevil ?]0;pwned? ?[2J end\n"
	if resp.Log != want {
		t.Errorf("got %q\nwant %q", resp.Log, want)
	}
	if !strings.Contains(s.Do(helperipc.Request{Op: helperipc.OpLogs, Name: "demo"}).Log, "line 62\n") {
		t.Error("default should return the last 40 lines")
	}

	for name, req := range map[string]helperipc.Request{
		"traversal": {Op: helperipc.OpLogs, Name: "../../etc/shadow"},
		"missing":   {Op: helperipc.OpLogs, Name: "nope"},
		"too many":  {Op: helperipc.OpLogs, Name: "demo", Lines: helperipc.MaxLogLines + 1},
		"extra":     {Op: helperipc.OpLogs, Name: "demo", Image: "base"},
		"list+n":    {Op: helperipc.OpList, Lines: 5},
	} {
		if s.Do(req).Error == "" {
			t.Errorf("%s: accepted", name)
		}
	}

	// A symlink in place of the log must not be followed.
	os.Symlink("/etc/passwd", filepath.Join(s.cfg.LogDir, "link.console"))
	if s.Do(helperipc.Request{Op: helperipc.OpLogs, Name: "link"}).Error == "" {
		t.Error("followed a symlink")
	}
}

func TestImagesListsNothingWhenEmptyAndRejectsExtras(t *testing.T) {
	s := testServer(t)
	if r := s.Do(helperipc.Request{Op: helperipc.OpImages}); r.Error != "" || len(r.Images) != 0 {
		t.Fatalf("got %+v", r)
	}
	if s.Do(helperipc.Request{Op: helperipc.OpImages, Name: "x"}).Error == "" {
		t.Fatal("extra fields must be refused")
	}
}

func TestSandboxSpec(t *testing.T) {
	s := &Server{cfg: Config{TrustCallerOwnedFiles: true, SandboxRoot: "/run/scuro-helper/sandbox-root", KVMGid: 108, DevVFIO: "/dev/vfio"}}
	r := &running{runDir: "/run/scuro-helper/vms/a", qmp: "/run/scuro-helper/vms/a/qmp.sock", vfio: []string{"/dev/vfio/1"}}
	c := vm.Config{
		Arch: "amd64", QEMU: "/usr/bin/qemu-system-x86_64", Name: "a", CID: 1000, VCPUs: 2, MemoryMiB: 512,
		Kernel: "/var/lib/scuro/images/a/kernel", RootImage: "/var/lib/scuro/images/a/root.img",
		Verity:     vm.Verity{DataBlocks: 1, RootHash: strings.Repeat("a", 64), Salt: "-"},
		Scratch:    "/var/lib/scuro/vms/a/scratch.raw",
		Volumes:    []vm.Volume{{Name: "m", Mount: "/models", File: "/var/lib/scuro/volumes/m.img", Verity: vm.Verity{DataBlocks: 1, RootHash: strings.Repeat("b", 64), Salt: "00"}}},
		QMPSocket:  r.qmp,
		ConsoleLog: "/var/log/scuro/a.console",
		GPUs:       []string{"0000:01:00.0"},
		PeerDisk:   "/run/scuro-helper/vms/a/peer.img",
	}
	hostVol := c.Volumes[0].File
	vols := c.Volumes
	sp := s.sandboxSpec(&c, r, 64000)
	if vols[0].File != hostVol {
		t.Error("sandboxSpec changed the caller's volume slice")
	}
	if c.Kernel != "/vm/kernel" || c.RootImage != "/vm/root.img" || c.Scratch != "/vm/scratch.raw" ||
		c.ConsoleLog != "/vm/console.log" || c.QMPSocket != "/run/vm/qmp.sock" || c.Volumes[0].File != "/vm/vol0.img" || c.PeerDisk != "/vm/peer.img" {
		t.Errorf("paths not moved into the sandbox: %+v", c)
	}
	argv, err := c.Argv()
	if err != nil {
		t.Fatal(err)
	}
	sp.Argv = argv
	if err := sp.Validate(); err != nil {
		t.Fatal(err)
	}
	if want := []string{"/dev/kvm", "/dev/vfio/vfio", "/dev/vfio/1"}; !sp.Sysfs || !slices.Equal(sp.Devices, want) {
		t.Errorf("GPU devices: sysfs=%v %v", sp.Sysfs, sp.Devices)
	}
	writable := map[string]bool{}
	for _, b := range sp.Binds {
		writable[b.Dst] = b.Writable
	}
	if _, ok := writable["/vm/peer.img"]; !ok || writable["/vm/peer.img"] {
		t.Errorf("peer disk must be bound read-only: %v", writable)
	}
	if writable["/vm/kernel"] || writable["/vm/root.img"] || writable["/vm/vol0.img"] ||
		!writable["/vm/scratch.raw"] || !writable["/vm/console.log"] || !writable["/run/vm"] {
		t.Errorf("wrong writable binds: %v", writable)
	}
}

func TestWritePeerDisk(t *testing.T) {
	s := testServer(t)
	path := filepath.Join(t.TempDir(), "peer.img")
	pub, err := s.writePeerDisk(path, "pi-box", os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o400 || fi.Size() != chansec.PeerDiskSize {
		t.Fatalf("peer disk: %v %v", fi, err)
	}
	b, _ := os.ReadFile(path)
	p, err := chansec.ParsePeerDisk(b)
	if err != nil || p.Name != "pi-box" || !p.CA.Equal(s.peerCA.Public) {
		t.Fatalf("parse: %v", err)
	}
	if want, err := chansec.PeerDiskPublic(b); err != nil || !pub.Equal(want) {
		t.Fatalf("writePeerDisk returned a key that is not the disk's: %v", err)
	}
	if _, err := s.writePeerDisk(path, "pi-box", os.Getuid()); err == nil {
		t.Error("overwrote an existing peer disk")
	}
}

func TestRouterIdentityOps(t *testing.T) {
	s := testServer(t)
	resp := s.Do(helperipc.Request{Op: helperipc.OpRouterIdentity})
	if resp.Error != "" || resp.RouterIdentity == nil || len(resp.RouterIdentity.Public) != channelkey.PublicKeySize || len(resp.RouterIdentity.Cert) == 0 {
		t.Fatalf("identity: %+v", resp)
	}
	// The same identity for the helper's lifetime.
	again := s.Do(helperipc.Request{Op: helperipc.OpRouterIdentity})
	if string(again.RouterIdentity.Public) != string(resp.RouterIdentity.Public) {
		t.Error("identity changed between calls")
	}
	// The daemon's side of a real handshake, signed through Do.
	id, err := chansec.NewRemoteIdentity(resp.RouterIdentity.Public, resp.RouterIdentity.Cert, func(msg []byte) ([]byte, error) {
		r := s.Do(helperipc.Request{Op: helperipc.OpRouterSign, SignMsg: msg})
		if r.Error != "" {
			return nil, errors.New(r.Error)
		}
		return r.Signature, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	agent, err := chansec.NewIdentity("agent.scuro")
	if err != nil {
		t.Fatal(err)
	}
	a, b := net.Pipe()
	errc := make(chan error, 1)
	go func() {
		tc, err := id.Server(b, chansec.Exactly(agent.Public), 2*time.Second)
		if err == nil {
			tc.Close()
		}
		errc <- err
	}()
	tc, err := agent.Client(a, chansec.Exactly(id.Public), 2*time.Second)
	if err != nil {
		t.Fatalf("handshake through the helper: %v", err)
	}
	tc.Close()
	if err := <-errc; err != nil {
		t.Fatalf("server side: %v", err)
	}
}

func TestRouterOpsReject(t *testing.T) {
	s := testServer(t)
	cases := map[string]helperipc.Request{
		"sign arbitrary data": {Op: helperipc.OpRouterSign, SignMsg: []byte("hello")},
		"sign nothing":        {Op: helperipc.OpRouterSign},
		"sign extra name":     {Op: helperipc.OpRouterSign, SignMsg: []byte("x"), Name: "a"},
		"identity with msg":   {Op: helperipc.OpRouterIdentity, SignMsg: []byte("x")},
		"identity with name":  {Op: helperipc.OpRouterIdentity, Name: "a"},
		"identity with owner": {Op: helperipc.OpRouterIdentity, Owner: 5},
		"msg on other op":     {Op: helperipc.OpList, SignMsg: []byte("x")},
	}
	for name, req := range cases {
		if r := s.Do(req); r.Error == "" {
			t.Errorf("%s: accepted", name)
		}
	}
	s.routerKey = nil
	if r := s.Do(helperipc.Request{Op: helperipc.OpRouterIdentity}); r.Error == "" {
		t.Error("identity answered without a key")
	}
}

func TestPeerIdentityOps(t *testing.T) {
	s := testServer(t)
	if r := s.Do(helperipc.Request{Op: helperipc.OpPeerIdentity}); r.Error == "" {
		t.Fatal("identity answered without a key file configured")
	}
	path := filepath.Join(t.TempDir(), "peer.key")
	k, err := chansec.LoadOrCreateKey(path, "peer.scuro")
	if err != nil {
		t.Fatal(err)
	}
	s.peerKey = k
	r := s.Do(helperipc.Request{Op: helperipc.OpPeerIdentity})
	if r.Error != "" || r.PeerIdentity == nil || len(r.PeerIdentity.Public) != channelkey.PublicKeySize {
		t.Fatalf("identity: %+v", r)
	}
	// The key survives a restart: same public key from the same file.
	k2, err := chansec.LoadOrCreateKey(path, "peer.scuro")
	if err != nil || string(k2.Public) != string(r.PeerIdentity.Public) {
		t.Fatalf("key changed across loads: %v", err)
	}
	for name, req := range map[string]helperipc.Request{
		"sign arbitrary data": {Op: helperipc.OpPeerSign, SignMsg: []byte("hello")},
		"sign nothing":        {Op: helperipc.OpPeerSign},
		"identity with msg":   {Op: helperipc.OpPeerIdentity, SignMsg: []byte("x")},
		"identity with name":  {Op: helperipc.OpPeerIdentity, Name: "a"},
		"sign with name":      {Op: helperipc.OpPeerSign, SignMsg: []byte("x"), Name: "a"},
	} {
		if r := s.Do(req); r.Error == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPeerKeyFileChecks(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "peer.key")
	if _, err := chansec.LoadOrCreateKey(path, "x"); err != nil {
		t.Fatal(err)
	}
	os.Chmod(path, 0o644)
	if _, err := chansec.LoadOrCreateKey(path, "x"); err == nil {
		t.Error("loaded a world-readable key file")
	}
	os.Chmod(path, 0o600)
	os.WriteFile(path, []byte("garbage"), 0o600)
	if _, err := chansec.LoadOrCreateKey(path, "x"); err == nil {
		t.Error("loaded a file that is not a key")
	}
}
