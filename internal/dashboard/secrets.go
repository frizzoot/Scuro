package dashboard

import (
	"bytes"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"scuro/internal/app"
	"scuro/internal/credential"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

// The Secrets screen: the credentials stored on this host for credential
// swap. Values are write-only: they are typed hidden, go straight to the daemon
// and are never shown, listed or kept by the dashboard.

// readOnlyOps are the only daemon requests a read-only dashboard may send.
var readOnlyOps = map[string]bool{
	helperipc.OpBuildInfo:       true,
	helperipc.OpVaultShow:       true,
	opVaultVerify:               true,
	helperipc.OpControlStatus:   true,
	helperipc.OpList:            true,
	helperipc.OpInfo:            true,
	helperipc.OpStartPlan:       true,
	helperipc.OpLogs:            true,
	helperipc.OpSecretListTyped: true,
	helperipc.OpNetwork:         true,
	opFirewallState:             true,
	opPeerList:                  true,
	opForwards:                  true,
	opHost:                      true,
	opPolicyScan:                true,
	helperipc.OpPolicies:        true,
	helperipc.OpImages:          true,
	helperipc.OpVaults:          true,
	helperipc.OpDisks:           true,
	helperipc.OpGPUs:            true,
	opStorage:                   true,
	opDetails:                   true,
	opDoctor:                    true, opProjects: true,
	opReport: true,
}

// mayChange is the one check every change goes through. In read-only mode it
// refuses, says so, and the caller sends nothing.
func (m *dashModel) mayChange() bool {
	if m.idleLocked && !m.roFixed && !m.set.ReadOnly {
		m.say("Read-only after inactivity. Press u to resume editing", true)
		return false
	}
	if m.readOnly {
		m.say("Read-only mode. Changes are disabled", true)
		return false
	}
	return true
}

type inputStep int

const (
	stepName inputStep = iota
	stepType
	stepUsername
	stepValue
)

// secretEntry is the state of typing a secret's name and value.
type secretEntry struct {
	step     inputStep
	name     string
	buf      []byte // what has been typed; wiped when the step ends
	username []byte // entered for this edit only; never loaded from the store
	isNew    bool
	back     dashMode // the screen to return to
	kind     credential.Kind
	tooLong  bool                      // never save a silently truncated value
	original helperipc.TypedSecretInfo // metadata snapshot, never a value
}

func (in *secretEntry) wipe() {
	in.wipeBuffer()
	for i := range in.username {
		in.username[i] = 0
	}
	in.username = nil
}

func (in *secretEntry) wipeBuffer() {
	for i := range in.buf {
		in.buf[i] = 0
	}
	in.buf = nil
}

func (m *dashModel) setSecrets(ss []helperipc.TypedSecretInfo) {
	var keep string
	if m.secSel >= 0 && m.secSel < len(m.secrets) {
		keep = m.secrets[m.secSel].Name
	}
	if m.secWant != "" {
		keep = m.secWant
	}
	m.secrets, m.secLoaded, m.secErr = ss, true, ""
	var found bool
	m.secSel, found = reselect(keysOf(ss, func(s helperipc.TypedSecretInfo) string { return s.Name }), keep, m.secSel)
	if found {
		m.secWant = ""
		return
	}
	if keep != "" && m.mode == modeSecret {
		m.mode = modeSecrets
		m.say("The secret was removed. Select a secret first", true)
	}
}

func (m *dashModel) secretsKey(k dashKey) *app.DashAction {
	n := len(m.secrets)
	k, handled, act := m.globalKey(k)
	if handled {
		return act
	}
	switch k.code {
	case keyUp, keyDown, keyPgUp, keyPgDn, keyHome, keyEnd:
		moveSel(&m.secSel, n, k.code)
	case keyEnter:
		if _, ok := m.pickedSecret(); ok {
			m.mode, m.secTop = modeSecret, 0
		}
	case keyRune:
		switch k.r {
		case 'n':
			if m.secretMayChange() {
				m.mode, m.in = modeInput, secretEntry{step: stepName, isNew: true, back: modeSecrets}
			}
		}
	}
	return nil
}

// secretKey handles keys on one secret's page.
func (m *dashModel) secretKey(k dashKey) *app.DashAction {
	s, ok := m.pickedSecret()
	if !ok {
		m.mode = modeSecrets
		return nil
	}
	switch k.code {
	case keyTab, keyBackTab:
		return m.tab(k)
	case keyEsc, keyEnter:
		m.mode = modeSecrets
	case keyUp:
		m.secSel = max(m.secSel-1, 0)
		m.secTop = 0
	case keyDown:
		m.secSel = max(min(m.secSel+1, len(m.secrets)-1), 0)
		m.secTop = 0
	case keyPgUp:
		m.secTop = max(0, m.secTop-max(m.h-6, 1))
	case keyPgDn:
		m.secTop += max(m.h-6, 1)
	case keyHome:
		m.secTop = 0
	case keyEnd:
		m.secTop = 1 << 20 // clamped by secretPage
	case keyRune:
		switch k.r {
		case 'q':
			m.mode = modeSecrets
		case 'j':
			return m.secretKey(dashKey{code: keyDown})
		case 'k':
			return m.secretKey(dashKey{code: keyUp})
		case '?', 'h':
			m.openHelp(modeSecret)
		case 'e':
			if m.secretMayChange() && m.secretSupported(s) {
				m.mode, m.in = modeInput, secretEntry{step: stepValue, name: s.Name, kind: s.Type, original: s, back: modeSecret}
				if s.Type == credential.UsernamePassword {
					m.in.step = stepUsername
				}
			}
		case 'u':
			return m.secretUsers(s)
		case 'd':
			if !m.secretMayChange() {
				return nil
			}
			a, q := app.ChangeRemoveSecret(s.Name, s.UsedBy).Dash()
			m.mode, m.confirm, m.prompt, m.confirmBack, m.promptDanger = modeConfirm, &a, q, modeSecret, true
		}
	}
	return nil
}

// secretPage draws one secret's page: its name, how it is protected, when it
// was set, who owns it and which VMs use it.
func (m *dashModel) secretPage(w, body int) []string {
	s, ok := m.pickedSecret()
	if !ok {
		return []string{m.fit([]seg{{" No secret selected", term.AnsiDim}}, w, false, "")}
	}
	p := panel{title: "SECRET " + term.Clean(s.Name)}
	p.kv("Type", secretTypeLabel(s.Type), "")
	p.kv("Version", strconv.FormatUint(s.Revision, 10), "")
	p.kv("Fields", term.CleanList(s.Fields), "")
	prot, style := app.SecretProtectionLabel(s.Sealed, s.Locked), term.AnsiGreen
	switch {
	case s.Locked:
		style = term.AnsiRed
	case !s.Sealed:
		style = term.AnsiYellow
	}
	p.kv("Storage", prot, style)
	p.kv("Set", time.Unix(s.Set, 0).Format("2006-01-02 15:04"), "")
	p.kv("Owner", m.ownerLabel(s.OwnerUID), "")
	if len(s.UsedBy) == 0 {
		p.kv("Used By", "-", term.AnsiDim)
	}
	p.list("Used By", s.UsedBy, len(s.UsedBy), "")
	lines := m.panelLines(p, w)
	return m.pageWindow(lines, max(body, 1), w, &m.secTop)
}

// secretUsers is u on a secret: the VMs whose policies name it, each one
// leading to its VM Rules. The value is never shown.
func (m *dashModel) secretUsers(s helperipc.TypedSecretInfo) *app.DashAction {
	if len(s.UsedBy) == 0 {
		m.say("No VM policy names "+term.Clean(s.Name), false)
		return nil
	}
	items := []menuItem{{label: "Back", note: "Return to the Secret"}}
	for _, vm := range s.UsedBy {
		items = append(items, menuItem{label: m.vmShown(vm), note: "View VM Rules"})
	}
	used := slices.Clone(s.UsedBy)
	m.askMenuInfo("Used By", []string{"VMs whose policies name " + term.Clean(s.Name) + ". After a change of value, swaps on the host use it at the next request. Swaps in the guest and verify workloads need a VM restart."},
		items, 0, modeSecret, func(i int) *app.DashAction {
			if i == 0 {
				return nil
			}
			return m.openVMRules(used[i-1])
		})
	return nil
}

func (m *dashModel) pickedSecret() (helperipc.TypedSecretInfo, bool) {
	if m.secSel < 0 || m.secSel >= len(m.secrets) {
		m.say("No secret selected", true)
		return helperipc.TypedSecretInfo{}, false
	}
	return m.secrets[m.secSel], true
}

// inputKey handles typing a secret's name (shown) or value (never shown).
func (m *dashModel) inputKey(k dashKey) *app.DashAction {
	in := &m.in
	cancel := func(msg string) *app.DashAction {
		in.wipe()
		m.mode = in.back
		if msg != "" {
			m.say(msg, false)
		}
		return nil
	}
	fail := func(msg string) *app.DashAction { cancel(""); m.say(msg, true); return nil }
	if in.step == stepType {
		switch k.code {
		case keyEsc:
			return cancel("Cancelled")
		case keyUp, keyDown, keyLeft, keyRight, keyTab, keyBackTab:
			choices := []credential.Kind{credential.APIKey, credential.Opaque, credential.UsernamePassword}
			at := 0
			for i, kind := range choices {
				if kind == in.kind {
					at = i
				}
			}
			delta := 1
			if k.code == keyUp || k.code == keyLeft || k.code == keyBackTab {
				delta = len(choices) - 1
			}
			in.kind = choices[(at+delta)%len(choices)]
		case keyEnter:
			if !m.secretMayChange() {
				return cancel("")
			}
			in.step = stepValue
			if in.kind == credential.UsernamePassword {
				in.step = stepUsername
			}
		}
		return nil
	}
	switch k.code {
	case keyEsc:
		return cancel("Cancelled")
	case keyBackspace:
		if len(in.buf) > 0 {
			// Drop one whole character, not one byte.
			_, size := utf8.DecodeLastRune(in.buf)
			for i := len(in.buf) - size; i < len(in.buf); i++ {
				in.buf[i] = 0
			}
			in.buf = in.buf[:len(in.buf)-size]
		}
	case keyRune:
		if len(in.buf)+utf8.RuneLen(k.r) <= daemon.MaxSecretBytes {
			in.buf = utf8.AppendRune(in.buf, k.r)
		} else {
			in.tooLong = true
			m.say("The input is longer than 4096 bytes. Cancel and enter it again", true)
		}
	case keyEnter:
		if in.step == stepName {
			name := string(in.buf)
			switch {
			case !policy.ValidName(name):
				m.say("A name has 1 to 63 characters: a-z, 0-9 and '-', starting with a letter", true)
				return nil
			case m.hasSecret(name):
				return fail("A secret with that name exists. Open it to replace its value")
			}
			in.wipe()
			in.name, in.step, in.kind = name, stepType, credential.APIKey
			return nil
		}
		if len(in.buf) == 0 {
			return cancel("No value given")
		}
		if in.tooLong {
			return fail("The input was longer than 4096 bytes. Nothing was stored")
		}
		if in.step == stepUsername {
			if _, err := credential.NewUsernamePassword(string(in.buf), "p"); err != nil {
				m.say("Enter a username on one line without a colon", true)
				return nil
			}
			in.username = bytes.Clone(in.buf)
			in.wipeBuffer()
			in.step = stepValue
			return nil
		}
		if !m.secretMayChange() {
			return cancel("")
		}
		if in.isNew && m.hasSecret(in.name) {
			return fail("A secret with that name now exists. Open it to change its value")
		}
		if !in.isNew && !m.secretEntryCurrent() {
			return fail("The secret changed during the edit. Examine it and enter the new value again")
		}
		val := string(in.buf)
		username := string(in.username)
		in.wipe()
		m.mode = in.back
		var p credential.Record
		var err error
		if in.kind == credential.UsernamePassword {
			p, err = credential.NewUsernamePassword(username, val)
		} else {
			p, err = credential.NewScalar(in.kind, val)
		}
		if err != nil {
			m.say(err.Error(), true)
			return nil
		}
		req := helperipc.Request{Op: helperipc.OpSecretSetTyped, Name: in.name, Credential: &p,
			SecretRevision: in.original.Revision, SecretCreateOnly: in.isNew}
		done := "Saved the secret " + in.name + ". The next request uses the new value"
		if in.kind != credential.UsernamePassword {
			done += ". VMs that hold their own copy need a restart"
		}
		return m.start(&app.DashAction{
			Req: req, Busy: "saving the secret " + in.name,
			Done: done})
	}
	return nil
}

func (m *dashModel) hasSecret(name string) bool {
	for _, s := range m.secrets {
		if s.Name == name {
			return true
		}
	}
	return false
}

func (m *dashModel) ownerLabel(uid int) string {
	if n, ok := m.owners[uid]; ok {
		return n
	}
	n := "uid " + strconv.Itoa(uid)
	if u, err := app.LookupUser(strconv.Itoa(uid)); err == nil {
		n = u.Username
	}
	if m.owners == nil {
		m.owners = map[int]string{}
	}
	m.owners[uid] = n
	return n
}

// inputField is the line shown while typing, and the column of the cursor in
// it (-1: no cursor, a choice is made with the arrows). The value is not
// echoed, not even as dots, and the cursor stays where it is while it is
// typed, so its length does not show either.
func (m *dashModel) inputField() (string, int) {
	w := max(m.w, 20)
	hidden := func(s string) (string, int) {
		r := []rune(s)
		if len(r) > w-3 {
			s = "Value (hidden): "
		}
		return s, 1 + textCells(s)
	}
	switch {
	case m.in.step == stepName:
		return m.fieldLine("New secret name: ", string(m.in.buf), w)
	case m.in.step == stepType:
		return "Type for " + term.Clean(m.in.name) + ": " + secretTypeLabel(m.in.kind), -1
	case m.in.step == stepUsername:
		return m.fieldLine("Username: ", string(m.in.buf), w)
	case m.in.kind == credential.UsernamePassword:
		return hidden("Password (hidden): ")
	case m.in.isNew:
		return hidden("Value for " + term.Clean(m.in.name) + " (hidden): ")
	}
	return hidden("New value for " + term.Clean(m.in.name) + " (hidden): ")
}

// secretsScreen draws the Secrets screen in body lines.
func (m *dashModel) secretsScreen(w, body int) []string {
	if m.secErr != "" {
		return []string{m.fit([]seg{{" " + m.secErr, term.AnsiRed}}, w, false, "")}
	}
	if !m.secLoaded {
		return []string{m.fit(plain(" "+m.loading()), w, false, "")}
	}
	if len(m.secrets) == 0 && m.secLocked {
		return []string{m.fit([]seg{{" The secret store is locked. The Secure Boot settings or the TPM changed. Root can start a new store (see the secrets guide).", term.AnsiRed}}, w, false, "")}
	}
	if len(m.secrets) == 0 {
		msg := " No secrets stored."
		if !m.readOnly {
			msg += " Press n to add one."
		}
		return []string{m.fit([]seg{{msg, term.AnsiDim}}, w, false, "")}
	}
	nw, uw, tw := len("NAME"), len("USED BY"), len("TYPE")
	owners := map[int]bool{}
	for _, s := range m.secrets {
		nw = max(nw, textCells(term.Clean(s.Name)))
		tw = max(tw, textCells(secretTypeLabel(s.Type)))
		uw = max(uw, textCells(usedBy(s)))
		owners[s.OwnerUID] = true
	}
	type column struct {
		head string
		w    int
		drop int
	}
	cols := []column{{"NAME", min(nw, 12), 0}, {"TYPE", min(tw, 21), 0}, {"VERSION", 8, 1}, {"USED BY", min(uw, 12), 4}, {"SET", 16, 3}, {"STORAGE", 13, 5}}
	if len(owners) > 1 {
		cols = append(cols, column{"OWNER", 8, 2})
	}
	width := func() int {
		n := 1 + 2*(len(cols)-1)
		for _, c := range cols {
			n += c.w
		}
		return n
	}
	for width() > w {
		at := -1
		for i, c := range cols {
			if c.drop > 0 && (at < 0 || c.drop < cols[at].drop) {
				at = i
			}
		}
		if at < 0 {
			break
		}
		cols = append(cols[:at], cols[at+1:]...)
	}
	if width() > w {
		cols[0].w = max(4, cols[0].w-(width()-w))
	}
	for i := range cols { // extra width: names, then used-by lists
		switch cols[i].head {
		case "NAME":
			cols[i].w += max(0, min(min(nw, 32)-cols[i].w, w-width()))
		}
	}
	for i := range cols {
		if cols[i].head == "USED BY" {
			cols[i].w += max(0, min(min(uw, 40)-cols[i].w, w-width()))
		}
	}
	cell := func(s string, n int) string {
		r := []rune(s)
		if len(r) > n {
			r = append(r[:max(n-1, 0)], '…')
		}
		return string(r) + strings.Repeat(" ", max(n-len(r), 0))
	}
	var head []string
	for _, c := range cols {
		head = append(head, cell(c.head, c.w))
	}
	lines := []string{
		m.fit([]seg{{" " + strings.Join(head, "  "), term.AnsiBold + term.AnsiDim}}, w, false, ""),
		m.fit([]seg{{" " + strings.Repeat("─", max(0, w-2)), term.AnsiDim}}, w, false, ""),
	}
	room := body - 2
	start := 0
	if m.secSel >= room {
		start = m.secSel - room + 1
	}
	for i := start; i < len(m.secrets) && len(lines) < body; i++ {
		s := m.secrets[i]
		segs := []seg{{" ", ""}}
		if i == m.secSel {
			segs[0] = seg{m.selMarker(), term.AnsiBold + term.AnsiBrightBlue}
		}
		for ci, c := range cols {
			text, style := "", ""
			switch c.head {
			case "NAME":
				text, style = term.Clean(s.Name), term.AnsiBold
			case "TYPE":
				text = secretTypeLabel(s.Type)
			case "VERSION":
				text = strconv.FormatUint(s.Revision, 10)
			case "USED BY":
				text, style = usedBy(s), term.AnsiDim
				if len(s.UsedBy) > 0 {
					style = ""
				}
			case "SET":
				text = time.Unix(s.Set, 0).Format("2006-01-02 15:04")
			case "STORAGE":
				text, style = app.SecretProtectionLabel(s.Sealed, s.Locked), term.AnsiGreen
				switch {
				case s.Locked:
					style = term.AnsiRed
				case !s.Sealed:
					style = term.AnsiYellow
				}
			case "OWNER":
				text = term.Clean(m.ownerLabel(s.OwnerUID))
			}
			segs = append(segs, seg{cell(text, c.w), style})
			if ci < len(cols)-1 {
				segs = append(segs, seg{"  ", ""})
			}
		}
		whole := ""
		if i == m.secSel {
			whole = stRev
		}
		lines = append(lines, m.fit(segs, w, true, whole))
	}
	return lines
}

func usedBy(s helperipc.TypedSecretInfo) string {
	if len(s.UsedBy) == 0 {
		return "-"
	}
	return term.CleanList(s.UsedBy)
}

func secretTypeLabel(kind credential.Kind) string {
	return term.Clean(kind.Label())
}

func supportedSecretMetadata(s helperipc.TypedSecretInfo) bool {
	fields := s.Type.FieldNames()
	match := len(fields) == len(s.Fields)
	for i := range fields {
		if i >= len(s.Fields) || fields[i] != s.Fields[i] {
			match = false
		}
	}
	return s.Schema == credential.Schema && s.Type.Supported() && match && s.Revision > 0
}

func (m *dashModel) secretSupported(s helperipc.TypedSecretInfo) bool {
	if supportedSecretMetadata(s) {
		return true
	}
	m.say("This secret uses a newer format. Install the current version of Scuro before replacing its value", true)
	return false
}

func (m *dashModel) secretMayChange() bool {
	if !m.mayChange() {
		return false
	}
	if !m.secLoaded || m.secErr != "" {
		m.say("Cannot read the secret metadata. Refresh, and verify the host installation before changing secrets", true)
		return false
	}
	return true
}

// Bind an edit to the record opened, even if a refresh changes the selection.
// Typed rotation also carries a revision guard enforced atomically by the daemon.
func (m *dashModel) secretEntryCurrent() bool {
	a := m.in.original
	for _, b := range m.secrets {
		if b.Name == m.in.name {
			return supportedSecretMetadata(b) && a.OwnerUID == b.OwnerUID && a.Type == b.Type &&
				a.Schema == b.Schema && a.Revision == b.Revision &&
				a.Set == b.Set && a.Bytes == b.Bytes && a.Sealed == b.Sealed
		}
	}
	return false
}

func (m *dashModel) secretInputPage(w int) []string {
	in := &m.in
	title := "NEW SECRET"
	if !in.isNew {
		title = "CHANGE SECRET " + term.Clean(in.name)
	}
	p := panel{title: title}
	if in.name != "" {
		p.kv("Name", term.Clean(in.name), "")
	}
	if in.step == stepName {
		p.kv("Name", "1-63 characters: a-z, 0-9 and -", "")
		p.kv("Next", "Choose a secret type, then enter its details", "")
	} else if in.step == stepType {
		p.kv("Type", secretTypeLabel(in.kind), term.AnsiBold)
		p.kv("API key", "One access token from a service", "")
		p.kv("General", "One secret value with no specific type", "")
		p.kv("Login", "A username and password for HTTP Basic sign-in", "")
		p.kv("Choose", "Use arrows or Tab, then Enter", "")
	} else {
		p.kv("Type", secretTypeLabel(in.kind), "")
		if in.kind == credential.UsernamePassword {
			if in.step == stepUsername {
				p.kv("Username", "Shown while entering it", "")
			} else {
				p.kv("Username", term.Clean(string(in.username)), "")
			}
			p.kv("Password", "Hidden while entering it", "")
			p.kv("Saving", "Replaces both fields. Enter both again to change them", "")
			p.kv("Use", "For services using HTTP Basic sign-in over HTTPS", "")
			p.kv("Limit", "One line per field. 4096 bytes in total", "")
		} else {
			p.kv("Value", "Hidden. Saved values are never shown", "")
			p.kv("Limit", "1-4096 bytes, one line", "")
		}
		if !in.isNew {
			p.kv("Version", strconv.FormatUint(in.original.Revision, 10)+" (verified when saved)", "")
		}
		p.kv("Applies", "The next request uses the saved value", "")
		if in.kind != credential.UsernamePassword {
			p.kv("Copies", "Restart VMs that hold their own copy after changing it", "")
		}
	}
	return m.panelLines(p, w)
}
