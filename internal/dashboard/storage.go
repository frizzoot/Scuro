package dashboard

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"

	"scuro/internal/app"
	"scuro/internal/cli"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

// The Assets screen: what Scuro keeps on this host (Images, Kernels, Vaults,
// Disks), plus the GPUs and Drives sections the Host screen shows from the
// same data:
//
//	Images   installed boot images: tier, release, who signed them, which VMs use them
//	Vaults   persistent encrypted disks that outlive their VM
//	Disks    the own disks of VMs started from imported images
//	GPUs     graphics cards and whether each is ready for the next VM (read-only)
//	Drives   the host's physical drives and the room left for images and disks (read-only)
//
// Everything comes from requests the CLI already makes (images, vaults, disks,
// and the VM list to join them), so the owner rules of the daemon and helper
// apply unchanged: you see and remove your own vaults and disks, root any.
// Vaults and disks hold data that cannot be recovered, so removing one asks
// for the VM's name to be typed.

// Local operations: not daemon requests. The loop runs them itself.
const (
	opStorage    = "dashboard-storage"     // read images, vaults, disks and VMs
	opImageSign  = "dashboard-image-sign"  // sign an image with the user's own key
	opImagePrune = "dashboard-image-prune" // remove the images that cannot start
)

// Sections of the Assets screen (GPUs and Drives are shown on the Host screen).
const (
	stImages = iota
	stVaults
	stDisks
	stGPUs
	stDrives
	stKernels
	numStSections
)

// typeConfirm is a question that is answered by typing a name, for things
// that cannot be undone and lose data.
type typeConfirm struct {
	question string // the question, without the typed part
	want     string // what must be typed
	buf      []rune
	act      app.DashAction
	back     dashMode
}

func (m *dashModel) stCount() int { return m.stSectionLen(m.stSec) }

func (m *dashModel) setStorage(d *app.StorageData) {
	m.stor, m.stLoaded, m.stErr = d, true, ""
	for i := range m.stSel {
		m.stSel[i] = max(min(m.stSel[i], m.stSectionLen(i)-1), 0)
	}
}

func (m *dashModel) stSectionLen(sec int) int {
	if m.stor == nil {
		return 0
	}
	switch sec {
	case stImages:
		return len(m.stor.Images)
	case stVaults:
		return len(m.stor.Vaults)
	case stGPUs:
		return len(m.stor.Cards)
	case stKernels:
		return len(m.stor.Kernels)
	case stDrives:
		if m.host == nil {
			return 0
		}
		return len(m.host.S.Drives)
	}
	return len(m.stor.Disks)
}

func (m *dashModel) stKey(k dashKey) *app.DashAction {
	n := m.stCount()
	sel := &m.stSel[m.stSec]
	k, handled, act := m.globalKey(k)
	if handled {
		return act
	}
	switch k.code {
	case keyEnter:
		if m.stSec == stVaults {
			return m.openVault()
		}
	case keyUp, keyDown, keyPgUp, keyPgDn, keyHome, keyEnd:
		moveSel(sel, n, k.code)
	case keyRune:
		switch k.r {
		case 'd':
			return m.stRemove()
		case 'r':
			if m.stSec == stImages {
				return m.newVMFromImage()
			}
			if m.stSec == stVaults {
				return m.vaultFilePrompt(true)
			}
		case 'b':
			if m.stSec == stVaults {
				return m.vaultBackupPrompt()
			}
		case 'u':
			if m.stSec == stVaults {
				return m.vaultUpgradePrompt()
			}
		case 'v':
			if m.stSec == stVaults {
				return m.vaultFilePrompt(false)
			}
		case 't', 'g':
			if k.r == 'g' && m.stSec == stVaults {
				return m.vaultKeygenPrompt()
			}
			if m.stSec == stGPUs {
				return m.gpuHandoff(k.r == 't')
			}
		case 'p':
			if m.stSec == stImages {
				return m.imagesPrune()
			}
		case 's':
			if m.stSec == stImages {
				return m.imageSign()
			}
		}
	}
	return nil
}

// askStorage opens a yes/no question that returns to the Assets screen.
func (m *dashModel) askStorage(prompt string, a app.DashAction, danger bool) {
	m.mode, m.confirm, m.prompt, m.confirmBack, m.promptDanger = modeConfirm, &a, prompt, modeStorage, danger
}

// stRemove removes the selected image, vault or disk (asking first).
func (m *dashModel) stRemove() *app.DashAction {
	if m.stSec == stDrives {
		if m.mayChange() {
			m.say("Drives cannot be removed here", true)
		}
		return nil
	}
	if m.stSec == stKernels {
		if m.mayChange() {
			m.say("Kernels cannot be removed here", true)
		}
		return nil
	}
	if m.stor == nil || m.stSel[m.stSec] >= m.stCount() {
		m.say("Select an image, vault or disk to review its removal", true)
		return nil
	}
	if !m.mayChange() {
		return nil
	}
	i := m.stSel[m.stSec]
	switch m.stSec {
	case stGPUs:
		m.say("GPUs cannot be removed here", true)
	case stImages:
		im := m.stor.Images[i]
		name := term.Clean(im.Name)
		if users := app.ImageUsers(m.stor.VMs, im.Name); len(users) > 0 {
			m.say(fmt.Sprintf("Image %s is used by %s. Remove %s first", name, term.CleanList(users), term.Plural(len(users), "that VM", "those VMs")), true)
			return nil
		}
		a, q := app.ChangeRemoveImage(im.Name).Dash()
		m.askStorage(q, a, true)
	case stVaults:
		v := m.stor.Vaults[i]
		if v.Error != "" {
			m.say("Scuro cannot read this vault. Keep its files and check scuro vault show "+term.Clean(v.Name)+" before removing it", true)
			return nil
		}
		name := term.Clean(v.Name)
		if v.InUse {
			m.say("The VM "+name+" is running. Stop it before removing its vault", true)
			return nil
		}
		_, saved := app.VMOfName(m.stor.VMs, v.Name)
		c := app.ChangeRemoveVault(v.Name, saved)
		a, _ := c.Dash()
		m.typeAsk(c.Question, v.Name, a)
	case stDisks:
		d := m.stor.Disks[i]
		name := term.Clean(d.Name)
		if d.InUse {
			m.say("The VM "+name+" is running. Stop it before removing its disk", true)
			return nil
		}
		c := app.ChangeRemoveDisk(d.Name)
		a, _ := c.Dash()
		m.typeAsk(c.Question, d.Name, a)
	}
	return nil
}

// typeAsk opens a question that is confirmed by typing the VM's name.
func (m *dashModel) typeAsk(question, want string, a app.DashAction) {
	m.mode, m.tc = modeTypeConfirm, typeConfirm{question: question, want: want, act: a, back: modeStorage}
}

func (m *dashModel) typeKey(k dashKey) *app.DashAction {
	tc := &m.tc
	switch k.code {
	case keyEsc:
		m.mode = tc.back
		m.say("Cancelled", false)
	case keyBackspace:
		if len(tc.buf) > 0 {
			tc.buf = tc.buf[:len(tc.buf)-1]
		}
	case keyRune:
		if len(tc.buf) < 80 {
			tc.buf = append(tc.buf, k.r)
		}
	case keyEnter:
		if _, fits := m.typeLines(max(m.w, 20)); !fits {
			m.say("Enlarge the window to read the whole question", true)
			return nil
		}
		m.mode = tc.back
		if string(tc.buf) != tc.want {
			m.say("The name does not match. Nothing was removed", true)
			return nil
		}
		act := tc.act
		return m.start(&act)
	}
	return nil
}

// typePrompt is the line where the name is typed, and the column of the
// cursor. The question and the exact name to type are drawn above it (see
// typeLines), so the lead stays short and the typed text always has room.
func (m *dashModel) typePrompt(w int) (string, int) {
	if _, fits := m.typeLines(w); !fits {
		return "Resize to confirm", -1
	}
	return m.fieldLine("Type to confirm: ", string(m.tc.buf), w)
}

// typeLines are the lines above the field of a typed confirmation: the whole
// question, then the name to type, each wrapped to the window (a name wider
// than the window is cut into pieces, never shortened). fits says they all
// show between the header and the field; when they do not, the question
// cannot be answered until the window is larger, so nothing is accepted
// unread.
func (m *dashModel) typeLines(w int) ([]string, bool) {
	width := max(w-2, 10)
	lines := wrapText(term.Clean(m.tc.question), width)
	name := []rune("Name: " + term.Clean(m.tc.want))
	for len(name) > width {
		lines = append(lines, string(name[:width]))
		name = name[width:]
	}
	lines = append(lines, string(name))
	room := max(m.h, 6) - 5 // header (3), field and key line
	return lines, len(lines) <= room
}

// imagesPrune asks to remove every image that cannot start.
func (m *dashModel) imagesPrune() *app.DashAction {
	if m.stor == nil {
		return nil
	}
	if !m.mayChange() {
		return nil
	}
	names := app.PruneCandidates(m.stor.Images)
	if len(names) == 0 {
		m.say("No images are marked unusable. Nothing to remove", false)
		return nil
	}
	if len(names) == len(m.stor.Images) {
		m.say("No image can start. The cause is probably a problem with the signing keys. Remove single images instead", true)
		return nil
	}
	// Every image that goes is listed, and the review must be seen to its
	// end before it can be accepted. Images are the host's, not a project's.
	info := []string{fmt.Sprintf("%d %s cannot start. Images belong to the whole host: removing them affects every VM and user of it, whatever project Home shows. VMs cannot start from them until they are built or imported again.",
		len(names), term.Plural(len(names), "image", "images")), ""}
	for _, n := range names {
		why := ""
		for _, im := range m.stor.Images {
			if im.Name == n {
				why = term.UpperFirst(im.Error)
			}
		}
		info = append(info, "Remove "+term.Clean(n)+": "+term.Clean(why))
	}
	label := fmt.Sprintf("Remove %d %s", len(names), term.Plural(len(names), "Image", "Images"))
	items := []menuItem{
		{label: "Cancel", note: "Keep Every Image"},
		{label: label, note: "Remove Exactly the Images Listed Above", danger: true},
	}
	reviewed := slices.Clone(names)
	m.askMenuInfo("Remove the unusable images?", info, items, 0, modeStorage, func(i int) *app.DashAction {
		if i != 1 {
			return nil
		}
		if m.stor == nil || !slices.Equal(app.PruneCandidates(m.stor.Images), reviewed) {
			m.say("The unusable images changed while the review was open. Nothing was removed. Review them again", true)
			return m.imagesPrune()
		}
		return m.start(&app.DashAction{Req: helperipc.Request{Op: opImagePrune}, Argv: reviewed, Local: true,
			Busy: "removing the unusable images", Done: fmt.Sprintf("Removed %d %s", len(reviewed), term.Plural(len(reviewed), "image", "images"))})
	})
	return nil
}

// imageSign asks to sign the selected image with the user's own key.
func (m *dashModel) imageSign() *app.DashAction {
	if m.stor == nil || m.stSel[stImages] >= len(m.stor.Images) {
		m.say("Select the image to sign", true)
		return nil
	}
	if !m.mayChange() {
		return nil
	}
	im := m.stor.Images[m.stSel[stImages]]
	name := term.Clean(im.Name)
	switch {
	case im.Error != "":
		m.say("Image "+name+" cannot be signed: "+strings.ToLower(term.Clean(shortReason(im.Error))), true)
		return nil
	case im.Release != 0:
		m.say("Image "+name+" already has release "+fmt.Sprint(im.Release), false)
		return nil
	}
	m.askStorage(fmt.Sprintf("Sign the image %s with the local signing key? Sign only images that you built. [y/N]", name),
		app.DashAction{Req: helperipc.Request{Op: opImageSign}, Argv: []string{im.Name}, Local: true,
			Busy: "signing " + name, Done: "Signed the image " + name}, false)
	return nil
}

// shortReason cuts a helper error to its first sentence.
func shortReason(s string) string {
	if i := strings.Index(s, ": "); i >= 0 && i < 24 {
		s = s[i+2:]
	}
	return term.UpperFirst(s)
}

// runImageSign signs one image through the same code as `scuro image sign`,
// with the output kept.
func runImageSign(name string) error {
	var out, errb bytes.Buffer
	if rc := cli.ImagesSign([]string{"-y", name}, nil, &out, &errb); rc != 0 {
		return errors.New(firstError(errb.String(), "The image was not signed"))
	}
	return nil
}

// firstError picks the message out of "Error: ..." output.
func firstError(text, fallback string) string {
	for _, l := range strings.Split(text, "\n") {
		if msg, ok := strings.CutPrefix(strings.TrimSpace(l), "Error:"); ok && strings.TrimSpace(msg) != "" {
			return strings.TrimSpace(msg)
		}
	}
	return fallback
}

// pruneImages removes the named images one by one. It stops short only on a
// daemon that cannot be reached; a refusal (an image in use, another user's)
// is counted and reported.
func pruneImages(be app.Backend, names []string) error {
	failed, why := 0, ""
	for _, n := range names {
		resp, err := be(app.ChangeRemoveImage(n).Req)
		switch {
		case err != nil:
			return fmt.Errorf("cannot reach the daemon: %w", err)
		case resp.Error != "":
			failed++
			if why == "" {
				why = resp.Error
			}
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d could not be removed: %s", failed, len(names), why)
	}
	return nil
}

func useColumn(inUse bool) (string, string) {
	if inUse {
		return "In Use", term.AnsiCyan
	}
	return "Idle", term.AnsiDim
}

// storageScreen draws the selected section in room lines.
func (m *dashModel) storageScreen(w, room int) []string {
	say := func(s, style string) []string { return []string{m.fit([]seg{{" " + s, style}}, w, false, "")} }
	if m.stErr != "" {
		return say(m.stErr, term.AnsiRed)
	}
	if !m.stLoaded || m.stor == nil {
		return say(m.loading(), "")
	}
	d := m.stor
	switch m.stSec {
	case stImages:
		if len(d.Images) == 0 {
			return say("No images installed", term.AnsiDim)
		}
		cols := []tcol{{head: "IMAGE", mid: true}, {head: "TIER", drop: 3}, {head: "RELEASE", drop: 4}, {head: "KERNEL", drop: 5}, {head: "OWNER", drop: 1}, {head: "USED BY", drop: 2}, {head: "STATUS", last: true}}
		var rows [][]tcell
		for _, im := range d.Images {
			status, style := "Ready", term.AnsiGreen
			switch {
			case im.Error != "" && im.Release != 0 && im.MinRelease > im.Release:
				// The detail line under the table gives both release numbers.
				status, style = "Rollback", term.AnsiYellow
			case im.Error != "":
				status, style = shortReason(im.Error), term.AnsiYellow
			}
			rel := "-"
			if im.Release != 0 {
				rel = fmt.Sprint(im.Release)
			}
			users := strings.Join(app.ImageUsers(d.VMs, im.Name), ", ")
			if users == "" {
				users = "-"
			}
			owner := im.Owner
			if owner == "" {
				owner = "-"
			}
			kern, kstyle := imageKernelCell(d.ImageKernels, im.Name)
			rows = append(rows, []tcell{{im.Name, term.AnsiBold}, {app.Dash(im.Tier), ""}, {rel, ""}, {kern, kstyle}, {owner, ""}, {users, ""}, {status, style}})
		}
		text := ""
		if sel := m.stSel[stImages]; sel >= 0 && sel < len(d.Images) {
			text = shortReason(d.Images[sel].Error)
			if d.Images[sel].Error == "" {
				text = ""
			}
		}
		return m.withDetail(w, room, text, false, func(room int) []string {
			return m.table(cols, rows, m.stSel[stImages], w, room)
		})
	case stVaults:
		if len(d.Vaults) == 0 {
			return say("No vaults", term.AnsiDim)
		}
		cols := []tcol{{head: "VAULT", mid: true}, {head: "SIZE"}, {head: "PROTECTION"}, {head: "OWNER", drop: 1}, {head: "USE", drop: 2}, {head: "VM STATE", last: true}}
		var rows [][]tcell
		for _, v := range d.Vaults {
			if v.Error != "" {
				rows = append(rows, []tcell{{app.Dash(v.Name), term.AnsiBold}, {"?", ""}, {"Needs attention", term.AnsiYellow}, {"-", ""}, {"", ""}, {term.Clean(v.Error), term.AnsiYellow}})
				continue
			}
			prot, pst := vaultProtectionCell(v)
			use, ust := useColumn(v.InUse)
			vm, vst := app.VMColumn(d.VMs, d.Unread, v.Name)
			rows = append(rows, []tcell{{v.Name, term.AnsiBold}, {term.HumanBytes(uint64(v.MiB) << 20), ""}, {prot, pst}, {m.ownerLabel(v.OwnerUID), ""}, {use, ust}, {vm, vst}})
		}
		sel := max(min(m.stSel[stVaults], len(d.Vaults)-1), 0)
		note, warn := m.vaultUpgradeNote(d.Vaults[sel])
		return m.withDetail(w, room, note, warn, func(room int) []string {
			return m.table(cols, rows, sel, w, room)
		})
	}
	if m.stSec == stGPUs {
		return m.gpuTable(d.Cards, w, room)
	}
	if m.stSec == stDrives {
		return m.driveTable(w, room)
	}
	if m.stSec == stKernels {
		return m.kernelTable(d, w, room)
	}
	if len(d.Disks) == 0 {
		return say("No VM disks", term.AnsiDim)
	}
	cols := []tcol{{head: "DISK", mid: true}, {head: "SIZE"}, {head: "IMAGE", drop: 3}, {head: "PERSISTENT", drop: 4}, {head: "OWNER", drop: 1}, {head: "USE", drop: 2}, {head: "VM STATE", last: true}}
	var rows [][]tcell
	for _, dk := range d.Disks {
		if dk.Unreadable {
			vm, vst := app.VMColumn(d.VMs, d.Unread, dk.Name)
			rows = append(rows, []tcell{{dk.Name, term.AnsiBold}, {"-", ""}, {"Record Unreadable", term.AnsiYellow}, {"Unknown", ""}, {"Unknown", ""}, {"Unknown", ""}, {vm, vst}})
			continue
		}
		kept := "Yes"
		if dk.Ephemeral {
			kept = "Until Stop"
		}
		use, ust := useColumn(dk.InUse)
		vm, vst := app.VMColumn(d.VMs, d.Unread, dk.Name)
		rows = append(rows, []tcell{{dk.Name, term.AnsiBold}, {term.HumanBytes(dk.Bytes), ""}, {dk.Image, ""}, {kept, ""}, {m.ownerLabel(dk.OwnerUID), ""}, {use, ust}, {vm, vst}})
	}
	return m.table(cols, rows, m.stSel[stDisks], w, room)
}

// storageCount is the number in the header: of the section shown. A read
// that failed is never a count of zero: Unknown before any read worked,
// and the last count read, marked as such, after one did.
func (m *dashModel) storageCount() string {
	if m.stErr != "" {
		if !m.stLoaded {
			return "Count unknown"
		}
		return m.storageCountOf() + ", last known"
	}
	return m.storageCountOf()
}

func (m *dashModel) storageCountOf() string {
	n := m.stSectionLen(m.stSec)
	switch m.stSec {
	case stImages:
		return fmt.Sprintf("%d %s", n, term.Plural(n, "image", "images"))
	case stVaults:
		return fmt.Sprintf("%d %s", n, term.Plural(n, "vault", "vaults"))
	case stGPUs:
		return fmt.Sprintf("%d %s", n, term.Plural(n, "GPU", "GPUs"))
	case stDrives:
		return fmt.Sprintf("%d %s", n, term.Plural(n, "drive", "drives"))
	case stKernels:
		return fmt.Sprintf("%d %s", n, term.Plural(n, "kernel", "kernels"))
	}
	return fmt.Sprintf("%d %s", n, term.Plural(n, "disk", "disks"))
}
