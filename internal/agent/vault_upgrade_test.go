package agent

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"scuro/internal/tpm"
	"scuro/internal/vaultformat"
)

// fakeKeys stands in for the TPM: a blob is "sealed" to a PCR value by
// carrying it, and opens only while the fake PCR holds that value.
type fakeKeys struct {
	pcr    [32]byte
	events []tpm.Event
}

func (f *fakeKeys) VaultMeasured() []tpm.Event { return f.events }
func (f *fakeKeys) seal(to [32]byte, key []byte) []byte {
	return append(append([]byte(nil), to[:]...), key...)
}
func (f *fakeKeys) UnsealKey(blob []byte) ([]byte, error) {
	if len(blob) < 32 || !bytes.Equal(blob[:32], f.pcr[:]) {
		return nil, tpm.ErrLocked
	}
	return append([]byte(nil), blob[32:]...), nil
}
func (f *fakeKeys) SealKeyTo(v [32]byte, key []byte) ([]byte, error) { return f.seal(v, key), nil }

func TestVaultUpgradeMovesTheKey(t *testing.T) {
	oldEvents := VaultEvents("root=old scuro.trust=k", "agent1", "work1")
	newEvents := VaultEvents("root=new scuro.trust=k", "agent2", "work1")
	oldPCR, newPCR := tpm.Replay(oldEvents), tpm.Replay(newEvents)
	key := bytes.Repeat([]byte{7}, scratchKeySize)

	oldBoot := &fakeKeys{pcr: oldPCR, events: oldEvents}
	newBoot := &fakeKeys{pcr: newPCR, events: newEvents}
	head := vaultHeader{kind: vaultKindSealed, blob: oldBoot.seal(oldPCR, key), upgradable: true}

	// The new boot reports its measurements and changes nothing.
	ans, changed := serveUpgrade(vaultformat.Upgrade{Mode: vaultformat.UpgradeMeasure}, head, false, newBoot)
	var reported []tpm.Event
	for _, e := range ans.Events {
		reported = append(reported, tpm.Event{Name: e.Name, Value: e.Value})
	}
	if !ans.Done || changed != nil || tpm.Replay(reported) != newPCR {
		t.Fatalf("measure: %+v %v", ans, changed)
	}
	target := hex.EncodeToString(newPCR[:])

	// Only the boot the key is sealed to can move it.
	if ans, changed := serveUpgrade(vaultformat.Upgrade{Mode: vaultformat.UpgradeReseal, Target: target}, head, false, newBoot); ans.Done || ans.Error == "" || changed != nil {
		t.Fatalf("reseal on the wrong boot: %+v", ans)
	}
	ans, changed = serveUpgrade(vaultformat.Upgrade{Mode: vaultformat.UpgradeReseal, Target: target}, head, false, oldBoot)
	if !ans.Done || changed == nil || len(changed.next) == 0 || !bytes.Equal(changed.blob, head.blob) {
		t.Fatalf("reseal: %+v %+v", ans, changed)
	}
	if bytes.Contains(mustEncode(t, ans), key) {
		t.Fatal("the answer carries the key")
	}
	head = *changed

	// Until the new boot runs, the old boot still opens the vault and keeps both blobs.
	h := head
	if k, write, err := openVaultKey(&h, oldBoot); err != nil || !bytes.Equal(k, key) || write || len(h.next) == 0 {
		t.Fatalf("old boot while pending: %v write=%v", err, write)
	}
	// A third boot opens neither.
	h = head
	if _, _, err := openVaultKey(&h, &fakeKeys{pcr: [32]byte{9}}); !errors.Is(err, tpm.ErrLocked) {
		t.Fatalf("other boot: %v", err)
	}
	// The new boot opens the second blob and makes it the only one.
	h = head
	k, write, err := openVaultKey(&h, newBoot)
	if err != nil || !bytes.Equal(k, key) || !write || len(h.next) != 0 {
		t.Fatalf("new boot: %v write=%v next=%d", err, write, len(h.next))
	}
	if _, _, err := openVaultKey(&h, oldBoot); !errors.Is(err, tpm.ErrLocked) {
		t.Fatalf("old boot after the upgrade completed: %v", err)
	}
}

func TestVaultUpgradeRefusals(t *testing.T) {
	k := &fakeKeys{}
	sealed := vaultHeader{kind: vaultKindSealed, blob: k.seal(k.pcr, []byte("key"))}
	for name, c := range map[string]struct {
		up    vaultformat.Upgrade
		head  vaultHeader
		fresh bool
	}{
		"new vault":   {vaultformat.Upgrade{Mode: vaultformat.UpgradeMeasure}, vaultHeader{}, true},
		"plain vault": {vaultformat.Upgrade{Mode: vaultformat.UpgradeMeasure}, vaultHeader{kind: vaultKindPlain}, false},
		"bad target":  {vaultformat.Upgrade{Mode: vaultformat.UpgradeReseal, Target: "zz"}, sealed, false},
		"bad mode":    {vaultformat.Upgrade{Mode: "run"}, sealed, false},
	} {
		if ans, changed := serveUpgrade(c.up, c.head, c.fresh, k); ans.Done || ans.Error == "" || changed != nil {
			t.Errorf("%s: %+v %v", name, ans, changed)
		}
	}
	// A header from before upgrades is marked for rewriting once opened.
	h := sealed
	if _, write, err := openVaultKey(&h, k); err != nil || !write {
		t.Fatalf("old header: %v write=%v", err, write)
	}
}

func mustEncode(t *testing.T, u vaultformat.Upgrade) []byte {
	t.Helper()
	b, err := u.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
