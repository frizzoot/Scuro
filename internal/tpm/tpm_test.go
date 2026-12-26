package tpm

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// swtpm starts a software TPM with a raw command socket, or skips the test
// when swtpm is not installed.
func swtpm(t *testing.T) *TPM { return swtpmIn(t, t.TempDir()) }

// swtpmIn is swtpm with its state in dir, so a second call with the same dir
// is the same TPM after a reboot (PCRs reset, owner seed kept).
func swtpmIn(t *testing.T, dir string) *TPM {
	tp, _ := swtpmStopped(t, dir)
	return tp
}

// swtpmStopped also returns an idempotent stop, for stopped-state backups.
func swtpmStopped(t *testing.T, dir string) (*TPM, func()) {
	t.Helper()
	bin, err := exec.LookPath("swtpm")
	if err != nil {
		t.Skip("swtpm not installed")
	}
	sock := filepath.Join(t.TempDir(), "data.sock")
	cmd := exec.Command(bin, "socket", "--tpm2", "--tpmstate", "dir="+dir,
		"--server", "type=unixio,path="+sock, "--ctrl", "type=unixio,path="+filepath.Join(filepath.Dir(sock), "ctrl.sock"),
		"--flags", "not-need-init")
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	stop := func() { once.Do(func() { cmd.Process.Kill(); cmd.Wait() }) }
	t.Cleanup(stop)
	var c net.Conn
	for i := 0; i < 100; i++ {
		if c, err = net.Dial("unix", sock); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	tp := New(c)
	if err := tp.Startup(); err != nil {
		t.Fatal(err)
	}
	return tp, stop
}

func events() []Event {
	return []Event{{"cmdline", "root=/dev/dm-0 ro"}, {"agent", "abcd"}, {"workload-start", ""}}
}

func TestMeasureAndQuote(t *testing.T) {
	tp := swtpm(t)
	if v, err := tp.ReadPCR(PCR); err != nil || v != ([32]byte{}) {
		t.Fatalf("PCR %d should start at zero: %x %v", PCR, v, err)
	}
	ev := events()
	for _, e := range ev {
		if err := tp.Extend(PCR, e.Digest()); err != nil {
			t.Fatal(err)
		}
	}
	got, err := tp.ReadPCR(PCR)
	if err != nil || got != Replay(ev) {
		t.Fatalf("PCR %x, replay %x, %v", got, Replay(ev), err)
	}

	h, ak, err := tp.CreateAK()
	if err != nil {
		t.Fatal(err)
	}
	defer tp.Flush(h)
	nonce := make([]byte, 32)
	rand.Read(nonce)
	attest, sig, err := tp.Quote(h, nonce, PCR)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyQuote(ak, attest, sig, nonce, PCR, Replay(ev)); err != nil {
		t.Fatalf("genuine quote refused: %v", err)
	}

	// A log that leaves out an event no longer matches.
	if err := VerifyQuote(ak, attest, sig, nonce, PCR, Replay(ev[:2])); !errors.Is(err, ErrPCRMismatch) {
		t.Errorf("shortened log: %v", err)
	}
	// A replayed quote (old nonce) is refused.
	other := bytes.Repeat([]byte{1}, 32)
	if err := VerifyQuote(ak, attest, sig, other, PCR, Replay(ev)); err == nil {
		t.Error("quote accepted for another nonce")
	}
	// Any change to the signed data breaks the signature.
	bad := append([]byte(nil), attest...)
	bad[len(bad)-1] ^= 1
	if err := VerifyQuote(ak, bad, sig, nonce, PCR, Replay(ev)); err == nil {
		t.Error("tampered quote accepted")
	}
	// Another key (a second AK from a fresh TPM) does not verify it.
	_, ak2, err := swtpm(t).CreateAK()
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyQuote(ak2, attest, sig, nonce, PCR, Replay(ev)); err == nil {
		t.Error("quote verified with the wrong key")
	}
	// The same TPM makes the same AK again (it is derived from the owner seed).
	h2, again, err := tp.CreateAK()
	if err != nil || !bytes.Equal(again, ak) {
		t.Errorf("AK not stable: %v", err)
	}
	tp.Flush(h2)
}

func TestParseAKRefusesOtherKeys(t *testing.T) {
	tmpl := akTemplate()
	// The template itself has an empty point.
	if _, err := ParseAK(tmpl); err == nil {
		t.Error("empty point accepted")
	}
	// Clear "restricted" in the attributes (bytes 4-7) of an otherwise valid key.
	p := append([]byte(nil), tmpl...)
	attrs := binary.BigEndian.Uint32(p[4:8]) &^ attrRestricted
	binary.BigEndian.PutUint32(p[4:8], attrs)
	if _, err := ParseAK(p); err == nil {
		t.Error("unrestricted key accepted")
	}
}

func TestReplay(t *testing.T) {
	if Replay(nil) != ([32]byte{}) {
		t.Error("empty log must give the reset value")
	}
	a, b := Replay(events()), Replay([]Event{events()[1], events()[0], events()[2]})
	if a == b {
		t.Error("order must matter")
	}
}

func TestSealUnseal(t *testing.T) {
	tp := swtpm(t)
	if err := tp.Extend(14, Event{"boot", "a"}.Digest()); err != nil {
		t.Fatal(err)
	}
	secret := bytes.Repeat([]byte{0xA5}, 64)
	blob, err := tp.Seal(14, secret)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, secret) {
		t.Fatal("blob holds the secret in the clear")
	}
	got, err := tp.Unseal(14, blob)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("unseal: %x %v", got, err)
	}
	// Unsealing twice works (nothing is consumed).
	if _, err := tp.Unseal(14, blob); err != nil {
		t.Fatal(err)
	}
	// Another measurement locks it.
	if err := tp.Extend(14, Event{"boot", "tampered"}.Digest()); err != nil {
		t.Fatal(err)
	}
	if _, err := tp.Unseal(14, blob); !errors.Is(err, ErrLocked) {
		t.Fatalf("want ErrLocked after the PCR changed, got %v", err)
	}
	// A different PCR is a different policy.
	if _, err := tp.Unseal(13, blob); !errors.Is(err, ErrLocked) {
		t.Fatalf("want ErrLocked for another PCR, got %v", err)
	}
	if _, err := tp.Unseal(14, blob[:len(blob)-3]); err == nil {
		t.Fatal("truncated blob accepted")
	}
}

func TestSealToAnotherBoot(t *testing.T) {
	dir := t.TempDir()
	old, next := []Event{{"boot", "old"}}, []Event{{"boot", "new"}}
	secret := bytes.Repeat([]byte{0x3C}, 64)

	tp := swtpmIn(t, dir)
	if err := tp.Extend(14, old[0].Digest()); err != nil {
		t.Fatal(err)
	}
	blob, err := tp.SealTo(14, Replay(next), secret)
	if err != nil {
		t.Fatal(err)
	}
	// The boot that sealed it cannot have it back: only the target can.
	if _, err := tp.Unseal(14, blob); !errors.Is(err, ErrLocked) {
		t.Fatalf("want ErrLocked on the sealing boot, got %v", err)
	}
	// Same TPM state, new power cycle (a copy, as in the test below).
	tp = swtpmIn(t, copyDir2(t, dir))
	if err := tp.Extend(14, next[0].Digest()); err != nil {
		t.Fatal(err)
	}
	got, err := tp.Unseal(14, blob)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("unseal on the target boot: %x %v", got, err)
	}
	if err := tp.Extend(14, Event{"boot", "more"}.Digest()); err != nil {
		t.Fatal(err)
	}
	if _, err := tp.Unseal(14, blob); !errors.Is(err, ErrLocked) {
		t.Fatalf("want ErrLocked after a further measurement, got %v", err)
	}
}

func TestSealSurvivesRebootOnlyOnSameTPMAndBoot(t *testing.T) {
	dir := t.TempDir()
	boot := func(tp *TPM, v string) {
		t.Helper()
		if err := tp.Extend(14, Event{"boot", v}.Digest()); err != nil {
			t.Fatal(err)
		}
	}
	first := swtpmIn(t, dir)
	boot(first, "good")
	secret := []byte("0123456789abcdef0123456789abcdef")
	blob, err := first.Seal(14, secret)
	if err != nil {
		t.Fatal(err)
	}
	// Same TPM state, new power cycle (swtpm stops with the test's cleanup
	// only at the end, so use a copy of the state for the second run).
	copyDir := copyDir2(t, dir)
	again := swtpmIn(t, copyDir)
	boot(again, "good")
	if got, err := again.Unseal(14, blob); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("same TPM, same boot: %x %v", got, err)
	}
	// A different TPM (new owner seed) cannot open the blob, whatever it measured.
	other := swtpm(t)
	boot(other, "good")
	if _, err := other.Unseal(14, blob); !errors.Is(err, ErrLocked) {
		t.Fatalf("other TPM: want ErrLocked, got %v", err)
	}
	// Same TPM state, but the guest booted something else.
	bad := swtpmIn(t, copyDir2(t, dir))
	boot(bad, "tampered")
	if _, err := bad.Unseal(14, blob); !errors.Is(err, ErrLocked) {
		t.Fatalf("same TPM, other boot: want ErrLocked, got %v", err)
	}
}

// copyDir2 copies a swtpm state directory, so a second TPM can start from it
// while the first is still running.
func copyDir2(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	ents, _ := os.ReadDir(src)
	for _, e := range ents {
		if b, err := os.ReadFile(filepath.Join(src, e.Name())); err == nil {
			os.WriteFile(filepath.Join(dst, e.Name()), b, 0o600)
		}
	}
	return dst
}

func TestShortAnswerIsAnErrorWithoutTheSizeItNames(t *testing.T) {
	r := reader{b: []byte{1, 2}}
	if b := r.take(1 << 40); b != nil || r.err == nil {
		t.Fatalf("take: %d bytes, %v", len(b), r.err)
	}
	if r.u8() != 0 || r.u16() != 0 || r.u32() != 0 || len(r.b2()) != 0 {
		t.Error("values after an error")
	}
	r = reader{b: []byte{1, 2, 3, 4, 5, 6, 7, 0, 1, 9}}
	if a, b, c, d := r.u8(), r.u16(), r.u32(), r.b2(); a != 1 || b != 0x203 || c != 0x4050607 || len(d) != 1 || d[0] != 9 || r.err != nil {
		t.Errorf("%x %x %x %x %v", a, b, c, d, r.err)
	}
}
