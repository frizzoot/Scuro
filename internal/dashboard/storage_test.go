package dashboard

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"scuro/internal/app"
	"scuro/internal/helperipc"
)

func storageModel() *dashModel {
	m := testModel()
	m.color = true
	m.stor = &app.StorageData{
		Images: []helperipc.ImageInfo{
			{Name: "base", Tier: "native", Release: 3, Owner: "agent"},
			{Name: "gpu", Tier: "native"},
			{Name: "old", Error: "image old: release 1 is older than 2 (rollback)"},
			{Name: "spare", Tier: "native", Release: 1},
		},
		Vaults: []helperipc.VaultInfo{
			{Name: "web", MiB: 2048, Mode: helperipc.VaultSealed, OwnerUID: 1000, InUse: true},
			{Name: "notes", MiB: 512, Mode: helperipc.VaultSealed, OwnerUID: 1000},
			{Name: "scrap", MiB: 64, Mode: helperipc.VaultPlain, OwnerUID: 1000},
		},
		Disks: []helperipc.DiskInfo{
			{Name: "debian", Image: "debian", Bytes: 8 << 30, OwnerUID: 1000},
			{Name: "tmp", Image: "debian", Bytes: 1 << 20, OwnerUID: 1000, Ephemeral: true, InUse: true},
		},
		Cards: []helperipc.GPUCard{
			{Addr: "0000:01:00.0", ID: "10de:2484", Group: 1, Driver: "vfio-pci", State: helperipc.CardHeld, Holder: "web"},
			{Addr: "0000:02:00.0", ID: "10de:2484", Group: 2, Driver: "nvidia", State: helperipc.CardHost},
			{Addr: "0000:03:00.0", ID: "10de:2484", Group: 3, Driver: "vfio-pci", State: helperipc.CardFree, Problems: []string{"IOMMU group 3 also contains 0000:03:01.0"}},
			{Addr: "0000:04:00.0", ID: "10de:2484", Group: -1, Driver: "vfio-pci", State: helperipc.CardQuarantined, Holder: "llm"},
		},
		VMs: []helperipc.VMInfo{
			{Name: "web", Image: "base", State: helperipc.StateRunning},
			{Name: "gpu", Image: "gpu", State: helperipc.StatePaused},
			{Name: "notes", Image: "base", State: helperipc.StateStopped},
			{Name: "debian", Image: "debian", State: helperipc.StateStopped},
		},
	}
	m.stLoaded = true
	m.mode = modeStorage
	m.owners = map[int]string{1000: "alex"}
	return m
}

func TestStorageSectionsShowTheJoins(t *testing.T) {
	m := storageModel()
	out := plainScreen(m)
	for _, want := range []string{"Scuro Dashboard", "4 images", "Images", "Kernels", "Vaults", "Disks", "IMAGE", "base", "agent", "notes, web", "Ready", "older than 2"} {
		if !strings.Contains(out, want) {
			t.Errorf("images: missing %q:\n%s", want, out)
		}
	}
	press(m, "\x1b[C\x1b[C") // Right past Kernels
	out = plainScreen(m)
	for _, want := range []string{"3 vaults", "VAULT", "2.0 GiB", "512.0 MiB", "Encrypted", "Not encrypted", "alex", "In Use", "Idle", "Running", "Stopped", "No VM"} {
		if !strings.Contains(out, want) {
			t.Errorf("vaults: missing %q:\n%s", want, out)
		}
	}
	press(m, "\x1b[C")
	out = plainScreen(m)
	for _, want := range []string{"2 disks", "DISK", "8.0 GiB", "Until Stop", "In Use", "Stopped", "No VM"} {
		if !strings.Contains(out, want) {
			t.Errorf("disks: missing %q:\n%s", want, out)
		}
	}
	// Assets holds Images, Kernels, Vaults and Disks; Right wraps around
	// them. The GPUs and drives are sections of the Host screen.
	press(m, "\x1b[C")
	if m.stSec != stImages {
		t.Fatalf("Right wraps around to Images, got %d", m.stSec)
	}
	press(m, "\x1b[D")
	if m.stSec != stDisks {
		t.Fatalf("Left from Images goes to Disks, got %d", m.stSec)
	}
	m.stSec = stGPUs
	if g, _ := m.place(); g != screenHost {
		t.Fatalf("GPUs belong to the Host screen, got %s", screenNames[g])
	}
	press(m, "]")
	if m.stSec != stDrives {
		t.Fatalf("] from GPUs goes to Drives, got %d", m.stSec)
	}
	press(m, "[")
	if m.stSec != stGPUs {
		t.Fatalf("[ from Drives goes to GPUs, got %d", m.stSec)
	}
}

func TestStorageRemoveImage(t *testing.T) {
	m := storageModel()
	// base is used by two VMs: refused, nothing asked.
	if a := press(m, "d"); a != nil || m.mode != modeStorage || !m.statusE || !strings.Contains(m.status, "notes, web") {
		t.Fatalf("image in use: %+v mode %v %q", a, m.mode, m.status)
	}
	m.stSel[stImages] = 3 // spare: no VM uses it
	if a := press(m, "d"); a != nil || m.mode != modeConfirm || !m.promptDanger || !strings.Contains(m.prompt, "Remove the image spare?") {
		t.Fatalf("d: %+v mode %v %q", a, m.mode, m.prompt)
	}
	if out := plainScreen(m); !strings.Contains(out, "IMAGE") {
		t.Errorf("the screen vanished behind the question:\n%s", out)
	}
	a := press(m, "y")
	if a == nil || a.Req.Op != helperipc.OpImageRemove || a.Req.Name != "spare" || m.mode != modeStorage {
		t.Fatalf("y: %+v mode %v", a, m.mode)
	}
	// Any other key cancels.
	m.busy = ""
	press(m, "d")
	if a = press(m, "n"); a != nil || m.status != "Cancelled" {
		t.Fatalf("n: %+v %q", a, m.status)
	}
}

func TestStorageVaultNeedsTheNameTyped(t *testing.T) {
	m := storageModel()
	press(m, "\x1b[C\x1b[C")
	// web is running.
	if a := press(m, "d"); a != nil || m.mode != modeStorage || !strings.Contains(m.status, "running") {
		t.Fatalf("running VM: %+v mode %v %q", a, m.mode, m.status)
	}
	m.stSel[stVaults] = 1 // notes: its VM is saved and stopped
	if a := press(m, "d"); a != nil || m.mode != modeTypeConfirm {
		t.Fatalf("d: %+v mode %v", a, m.mode)
	}
	if !strings.Contains(m.tc.question, "empty vault") {
		t.Errorf("a saved VM's vault warns about the empty one: %q", m.tc.question)
	}
	press(m, "no")
	out := plainScreen(m)
	if !strings.Contains(out, "Type to confirm: no_") || !strings.Contains(out, "Name: notes") || !strings.Contains(out, "permanently") {
		t.Errorf("prompt:\n%s", out)
	}
	if !strings.Contains(out, "VAULT") {
		t.Errorf("screen hidden while typing:\n%s", out)
	}
	// Wrong name: nothing happens.
	if a := press(m, "\r"); a != nil || m.mode != modeStorage || !m.statusE || !strings.Contains(m.status, "does not match") {
		t.Fatalf("wrong name: %+v mode %v %q", a, m.mode, m.status)
	}
	// Backspace works, Esc cancels.
	press(m, "d")
	press(m, "notex\x7f")
	if string(m.tc.buf) != "note" {
		t.Fatalf("backspace: %q", string(m.tc.buf))
	}
	press(m, "\x1b")
	if m.mode != modeStorage || m.status != "Cancelled" {
		t.Fatalf("Esc: mode %v %q", m.mode, m.status)
	}
	// The right name removes.
	press(m, "d")
	press(m, "notes")
	a := press(m, "\r")
	if a == nil || a.Req.Op != helperipc.OpVaultRemove || a.Req.Name != "notes" || m.mode != modeStorage {
		t.Fatalf("right name: %+v mode %v", a, m.mode)
	}
	// A vault with no VM has no extra warning.
	m.busy = ""
	m.stSel[stVaults] = 2
	press(m, "d")
	if strings.Contains(m.tc.question, "empty vault") {
		t.Errorf("no VM, no warning: %q", m.tc.question)
	}
}

func TestStorageDiskNeedsTheNameTyped(t *testing.T) {
	m := storageModel()
	m.stSec = stDisks
	m.stSel[stDisks] = 1
	if a := press(m, "d"); a != nil || m.mode != modeStorage || !strings.Contains(m.status, "running") {
		t.Fatalf("running: %+v %q", a, m.status)
	}
	m.stSel[stDisks] = 0
	press(m, "d")
	if m.mode != modeTypeConfirm || !strings.Contains(m.tc.question, "All data on it is lost") {
		t.Fatalf("mode %v %q", m.mode, m.tc.question)
	}
	press(m, "debian")
	if a := press(m, "\r"); a == nil || a.Req.Op != helperipc.OpDiskRemove || a.Req.Name != "debian" {
		t.Fatalf("%+v", a)
	}
}

func TestStorageTypedPromptKeepsTheTypedPartOnNarrowWindows(t *testing.T) {
	m := storageModel()
	m.stSec = stVaults
	m.stSel[stVaults] = 1
	press(m, "d")
	press(m, "not")
	m.w, m.h = 40, 24
	out := plainScreen(m)
	if !strings.Contains(out, "Type to confirm: not_") || !strings.Contains(out, "Name: notes") {
		t.Errorf("typed part cut:\n%s", out)
	}
	for _, l := range strings.Split(out, "\n") {
		if utf8.RuneCountInString(l) > 40 {
			t.Errorf("line too wide: %q", l)
		}
	}
}

func TestStoragePruneAndSign(t *testing.T) {
	m := storageModel()
	a := press(m, "p")
	if a != nil || m.mode != modeMenu || m.menu.title != "Remove the unusable images?" || !m.menu.items[1].danger ||
		!strings.Contains(strings.Join(m.menu.info, "\n"), "Remove old: ") {
		t.Fatalf("p: %+v mode %v %+v", a, m.mode, m.menu)
	}
	plainScreen(m) // the review is seen whole
	a = press(m, "\x1b[B\r")
	if a == nil || a.Req.Op != opImagePrune || !a.Local || strings.Join(a.Argv, ",") != "old" {
		t.Fatalf("remove: %+v", a)
	}
	m.busy = ""
	m.stor.Images = m.stor.Images[:2] // nothing unusable
	if a = press(m, "p"); a != nil || m.mode != modeStorage || !strings.Contains(m.status, "Nothing to remove") {
		t.Fatalf("nothing to prune: %+v %q", a, m.status)
	}
	m.stor.Images = []helperipc.ImageInfo{{Name: "a", Error: "x"}, {Name: "b", Error: "y"}}
	if a = press(m, "p"); a != nil || !m.statusE || !strings.Contains(m.status, "signing keys") {
		t.Fatalf("all unusable: %+v %q", a, m.status)
	}

	m = storageModel()
	m.stSel[stImages] = 0 // base has release 3
	if a = press(m, "s"); a != nil || !strings.Contains(m.status, "already has release 3") {
		t.Fatalf("signed: %+v %q", a, m.status)
	}
	m.stSel[stImages] = 2 // old: cannot start
	if a = press(m, "s"); a != nil || !m.statusE || !strings.Contains(m.status, "cannot be signed") {
		t.Fatalf("unusable: %+v %q", a, m.status)
	}
	m.stSel[stImages] = 1 // gpu: usable, no release
	if a = press(m, "s"); a != nil || m.mode != modeConfirm || m.promptDanger || !strings.Contains(m.prompt, "Sign only images that you built") {
		t.Fatalf("s: %+v mode %v %q", a, m.mode, m.prompt)
	}
	if a = press(m, "y"); a == nil || a.Req.Op != opImageSign || !a.Local || a.Argv[0] != "gpu" {
		t.Fatalf("y: %+v", a)
	}
	// p and s mean nothing on the other sections.
	m = storageModel()
	m.stSec = stVaults
	for _, k := range []string{"p", "s"} {
		if a = press(m, k); a != nil || m.mode != modeStorage {
			t.Fatalf("%s on vaults: %+v mode %v", k, a, m.mode)
		}
	}
}

func TestStorageReadOnly(t *testing.T) {
	m := storageModel()
	m.readOnly = true
	for sec := range stSectionNames {
		m.stSec = sec
		for _, k := range []string{"d", "s", "p"} {
			m.status = ""
			if a := press(m, k); a != nil || m.mode != modeStorage {
				t.Fatalf("%q in section %d: %+v mode %v", k, sec, a, m.mode)
			}
			if k == "d" && !strings.Contains(m.status, "Read-only") {
				t.Fatalf("no read-only note: %q", m.status)
			}
		}
	}
	if out := plainScreen(m); strings.Contains(out, "Remove") {
		t.Errorf("read-only key line offers changes:\n%s", out)
	}
}

func TestStorageResultRefreshes(t *testing.T) {
	m := storageModel()
	for _, op := range []string{helperipc.OpVaultRemove, helperipc.OpDiskRemove, helperipc.OpImageRemove, opImageSign, opImagePrune} {
		next := m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: op}, Done: "Done"}, resp: &helperipc.Response{}})
		if next == nil || next.Req.Op != opStorage || m.status != "Done" {
			t.Fatalf("%s: next %+v status %q", op, next, m.status)
		}
	}
	// A refusal from the daemon is shown and nothing is lost.
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: helperipc.OpVaultRemove}}, resp: &helperipc.Response{Error: "the vault belongs to another user"}})
	if !m.statusE || !strings.Contains(m.status, "another user") {
		t.Fatalf("%q", m.status)
	}
	// A new read keeps the selection on a valid row.
	m.stSel[stVaults] = 2
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: opStorage}}, stor: &app.StorageData{Vaults: m.stor.Vaults[:1]}, resp: &helperipc.Response{}})
	if m.stSel[stVaults] != 0 {
		t.Fatalf("selection %d", m.stSel[stVaults])
	}
	m.result(dashResult{act: app.DashAction{Req: helperipc.Request{Op: opStorage}}, err: errors.New("down"), resp: &helperipc.Response{}})
	if !strings.Contains(m.stErr, "Cannot read the storage") {
		t.Fatalf("%q", m.stErr)
	}
}

func TestReadStorageAndPrune(t *testing.T) {
	var asked []string
	be := func(r helperipc.Request) (*helperipc.Response, error) {
		asked = append(asked, r.Op)
		switch r.Op {
		case helperipc.OpImages:
			return &helperipc.Response{Images: []helperipc.ImageInfo{{Name: "a"}}}, nil
		case helperipc.OpVaults:
			return &helperipc.Response{Vaults: []helperipc.VaultInfo{{Name: "v"}}}, nil
		case helperipc.OpDisks:
			return &helperipc.Response{Disks: []helperipc.DiskInfo{{Name: "d"}}}, nil
		case helperipc.OpList:
			if !r.All {
				return nil, errors.New("must ask for saved VMs too")
			}
			return &helperipc.Response{VMs: []helperipc.VMInfo{{Name: "web"}}}, nil
		case helperipc.OpImageRemove:
			if r.Name == "busy" {
				return &helperipc.Response{Error: "the image busy is in use"}, nil
			}
			return &helperipc.Response{}, nil
		}
		return nil, errors.New("unexpected")
	}
	d, err := app.ReadStorage(be, true)
	if err != nil || len(d.Images) != 1 || len(d.Vaults) != 1 || len(d.Disks) != 1 || len(d.VMs) != 1 {
		t.Fatalf("%v %+v", err, d)
	}
	if err := pruneImages(be, []string{"x", "y"}); err != nil {
		t.Fatal(err)
	}
	err = pruneImages(be, []string{"x", "busy"})
	if err == nil || !strings.Contains(err.Error(), "1 of 2") || !strings.Contains(err.Error(), "in use") {
		t.Fatalf("%v", err)
	}
	if _, err := app.ReadStorage(func(helperipc.Request) (*helperipc.Response, error) { return &helperipc.Response{Error: "no"}, nil }, true); err == nil {
		t.Fatal("daemon error swallowed")
	}
	if got := firstError("Error: the key is missing\n  Hint: x\n", "fallback"); got != "the key is missing" {
		t.Fatalf("%q", got)
	}
	if got := firstError("nothing useful", "fallback"); got != "fallback" {
		t.Fatalf("%q", got)
	}
}

func TestStorageRenderFits(t *testing.T) {
	sgr := regexp.MustCompile("\x1b\\[[0-9;]*m")
	m := storageModel()
	m.stor.Images[0].Name = "e\x1b[2Jvil"
	m.stor.Vaults[0].Name = "v\x07ault"
	for sec := range stSectionNames {
		m.stSec = sec
		for _, mode := range []dashMode{modeStorage, modeTypeConfirm} {
			m.mode = mode
			m.tc = typeConfirm{question: "Delete the vault of x for good? Its data cannot be recovered.", want: "x"}
			for _, size := range [][2]int{{120, 20}, {60, 10}, {30, 8}, {10, 3}} {
				m.w, m.h = size[0], size[1]
				out := sgr.ReplaceAllString(m.render(), "")
				if strings.Count(out, "\n")+1 != max(m.h, 6) {
					t.Errorf("section %d size %v: %d lines", sec, size, strings.Count(out, "\n")+1)
				}
				if strings.ContainsAny(strings.ReplaceAll(out, "\n", ""), "\x07\x1b") {
					t.Errorf("control character on screen: %q", out)
				}
				for _, l := range strings.Split(out, "\n") {
					if utf8.RuneCountInString(l) > max(m.w, 20) {
						t.Errorf("section %d size %v: line too wide: %q", sec, size, l)
					}
				}
			}
		}
	}
}

func TestGPUsSection(t *testing.T) {
	m := storageModel()
	m.stSec = stGPUs
	m.w, m.h = 140, 20
	out := plainScreen(m)
	for _, want := range []string{"4 GPUs", "CARD", "0000:01:00.0", "Held", "In use by web", "In use by the host", "Blocked", "IOMMU group 3 also contains", "Quarantined", "Setup or cleanup for llm did not complete"} {
		if !strings.Contains(out, want) {
			t.Errorf("GPUs: missing %q:\n%s", want, out)
		}
	}
	// Read-only section: nothing is offered or removed.
	if a := press(m, "d"); a != nil || !strings.Contains(m.status, "cannot be removed") {
		t.Fatalf("d on a card: %+v %q", a, m.status)
	}
	m.stor.Cards = nil
	if out := plainScreen(m); !strings.Contains(out, "No graphics cards found") {
		t.Errorf("empty:\n%s", out)
	}
}

// TestTypedConfirmNeverAcceptsUnread: with a 63-character name at 60x16 the
// question, the whole name and the typed text all show, or nothing can be
// confirmed until the window is larger.
func TestTypedConfirmNeverAcceptsUnread(t *testing.T) {
	m := storageModel()
	name := strings.Repeat("n", 63)
	act := app.DashAction{Req: helperipc.Request{Op: helperipc.OpDiskRemove, Name: name}}
	m.typeAsk("Remove the disk of "+name+" permanently? Its data cannot be recovered.", name, act)
	m.w, m.h = 60, 16
	press(m, name)
	out := plainScreen(m)
	if !strings.Contains(out, "Type to confirm: ") || !strings.Contains(out, "Name: "+name[:50]) || !strings.Contains(out, name[50:]) {
		t.Fatalf("60x16:\n%s", out)
	}
	for _, l := range strings.Split(out, "\n") {
		if utf8.RuneCountInString(l) > 60 {
			t.Errorf("row wider than the window: %q", l)
		}
	}
	// Too short to show it all: only Esc, and Enter is refused.
	m.h = 7
	if hint := m.keyHint(60); strings.Contains(hint, "Enter") {
		t.Errorf("key line offers Enter: %q", hint)
	}
	if a := press(m, "\r"); a != nil || m.mode != modeTypeConfirm {
		t.Errorf("Enter on a question that does not fit: %+v %v", a, m.mode)
	}
	m.h = 16
	if a := press(m, "\r"); a == nil || a.Req.Name != name {
		t.Errorf("Enter once it fits: %+v", a)
	}
}

// TestFieldCursor: the terminal's cursor sits on the cell after the typed
// text, stays still while a hidden value is typed, and is hidden on choices.
func TestFieldCursor(t *testing.T) {
	m := storageModel()
	m.nativeCursor = true
	m.w, m.h = 60, 16
	m.typeAsk("Remove it?", "notes", app.DashAction{})
	press(m, "no")
	out := plainScreen(m)
	rows := strings.Split(out, "\n")
	if !m.caret.on || !strings.HasPrefix(rows[m.caret.row], " Type to confirm: no") || m.caret.col != len(" Type to confirm: no") {
		t.Fatalf("caret %+v on %q", m.caret, rows[m.caret.row])
	}
	if strings.Contains(out, "no_") {
		t.Error("a static underscore is drawn with the terminal's cursor")
	}
	press(m, "\x1b")
	plainScreen(m)
	if m.caret.on {
		t.Errorf("cursor still shown after Esc: %+v", m.caret)
	}
	// A hidden value: the cursor does not move as it is typed.
	m.in = secretEntry{step: stepValue, name: "k", isNew: true, back: modeSecrets}
	m.mode = modeInput
	plainScreen(m)
	before := m.caret
	press(m, "secret")
	plainScreen(m)
	if !before.on || m.caret != before {
		t.Errorf("hidden value moved the cursor: %+v then %+v", before, m.caret)
	}
}

// TestFrameCursor: the cursor goes back to its cell after rows are written,
// and nothing is sent for it when nothing changed.
func TestFrameCursor(t *testing.T) {
	rows := []string{"a", "b"}
	cur := caretPos{row: 1, col: 4, on: true}
	if f := frameWith(rows, nil, "", cur, caretPos{}); !strings.Contains(f, "\033[2;5H\033[?25h") {
		t.Errorf("first frame: %q", f)
	}
	if f := frameWith(rows, rows, "", cur, cur); strings.Contains(f, "25h") || strings.Contains(f, "25l") {
		t.Errorf("unchanged frame touched the cursor: %q", f)
	}
	if f := frameWith([]string{"a", "c"}, rows, "", cur, cur); !strings.HasSuffix(f, "\033[2;5H\033[?25h"+syncEnd) {
		t.Errorf("changed row: %q", f)
	}
	if f := frameWith(rows, rows, "", caretPos{}, cur); !strings.Contains(f, "\033[?25l") {
		t.Errorf("hide: %q", f)
	}
}

// An image shared by VMs of two projects says which use is the project's.
func TestScopedImageUse(t *testing.T) {
	m := homeModel(t)
	if got := m.imageUseNote("base"); got != "Used by 2 VMs" {
		t.Fatalf("All: %q", got)
	}
	m.setScope(homeScope{"/p/edge/scuro.json", "edge"})
	if got := m.imageUseNote("base"); got != "Used by 1 VM here, 1 more on the host" {
		t.Fatalf("edge: %q", got)
	}
}

func TestRemoveReviewsAllImages(t *testing.T) {
	m := testModel()
	m.w, m.h = 120, 32
	m.gotoSection(screenAssets, sectionIndex(screenAssets, "Images"))
	images := []helperipc.ImageInfo{{Name: "good"}}
	for i := 1; i <= 6; i++ {
		images = append(images, helperipc.ImageInfo{Name: fmt.Sprintf("broken-%d", i), Error: "unusable"})
	}
	m.setStorage(&app.StorageData{Images: images})
	press(m, "p")
	// The confirmation became a review that lists every target: each one
	// shown is one removed, and nothing else is.
	if m.mode != modeMenu {
		t.Fatalf("no review: mode %v", m.mode)
	}
	var shown []string
	for _, l := range m.menu.info {
		if name, ok := strings.CutPrefix(l, "Remove "); ok {
			name, _, _ = strings.Cut(name, ":")
			shown = append(shown, name)
		}
	}
	plainScreen(m) // the review is drawn, and seen to its end
	var a *app.DashAction
	for i := 0; i < 5 && a == nil; i++ {
		a = press(m, "\x1b[B\r")
	}
	if a == nil || strings.Join(a.Argv, ",") != strings.Join(shown, ",") || len(a.Argv) != 6 {
		t.Errorf("reviewed %v, removing %+v", shown, a)
	}
}
