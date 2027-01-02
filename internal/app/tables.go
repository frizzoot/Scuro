package app

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"scuro/internal/helperipc"
	"scuro/internal/proto"
	"scuro/internal/term"
)

// FormatUptime renders seconds as 45s, 12m, 3h05m or 2d04h.
func FormatUptime(sec int64) string {
	switch {
	case sec < 0:
		return "-"
	case sec < 60:
		return fmt.Sprintf("%ds", sec)
	case sec < 3600:
		return fmt.Sprintf("%dm", sec/60)
	case sec < 86400:
		return fmt.Sprintf("%dh%02dm", sec/3600, sec%3600/60)
	}
	return fmt.Sprintf("%dd%02dh", sec/86400, sec%86400/3600)
}

// State shows a VM's state.
func State(v helperipc.VMInfo) string { return v.State }

// Shown is how an enumerated value reads on screen: first letter capital,
// "ok" as OK. Piped output and JSON keep the raw word.
func Shown(s string) string {
	switch s {
	case "ok":
		return "OK"
	case "waiting":
		return "Pending"
	}
	return term.UpperFirst(s)
}

// E2E shows whether a VM's VM-to-VM streams are encrypted end to end.
func E2E(v helperipc.VMInfo) string {
	if v.EndToEnd == helperipc.EndToEndOn {
		return "on"
	}
	return "off"
}

// Health shows a VM's health; "-" when unknown (stopped, paused, old image).
func Health(v helperipc.VMInfo) string { return Dash(v.Health) }

// pctUse is how full one disk is, "-" when the VM has none, and its colour.
func pctUse(used, total int64) (string, string) {
	if total <= 0 {
		return "-", term.AnsiDim
	}
	pct := int(used * 100 / total)
	return fmt.Sprintf("%d%%", pct), UsageStyle(pct)
}

// ScratchUse and vaultUse are the SCRATCH and VAULT cells.
func ScratchUse(v helperipc.VMInfo) (string, string) {
	if v.Stats == nil {
		return "-", term.AnsiDim
	}
	return pctUse(v.Stats.ScratchUsed, v.Stats.ScratchTotal)
}

func VaultUse(v helperipc.VMInfo) (string, string) {
	if v.Stats == nil {
		return "-", term.AnsiDim
	}
	return pctUse(v.Stats.VaultUsed, v.Stats.VaultTotal)
}

// DiskUse shows how full the scratch and vault disks are as scratch/vault
// percentages, with "-" for a disk the VM does not have, e.g. 12%/-.
func DiskUse(v helperipc.VMInfo) string {
	if v.Stats == nil || (v.Stats.ScratchTotal == 0 && v.Stats.VaultTotal == 0) {
		return "-"
	}
	pct := func(used, total int64) string {
		if total <= 0 {
			return "-"
		}
		return fmt.Sprintf("%d%%", used*100/total)
	}
	return pct(v.Stats.ScratchUsed, v.Stats.ScratchTotal) + "/" + pct(v.Stats.VaultUsed, v.Stats.VaultTotal)
}

// UsageStyle colours a usage percentage: green, yellow from 70%, red from 90%.
func UsageStyle(pct int) string {
	switch {
	case pct >= 90:
		return term.AnsiRed
	case pct >= 70:
		return term.AnsiYellow
	}
	return term.AnsiGreen
}

// BarWidth is the number of cells in a usage bar.
const BarWidth = 6

// UsageBar draws pct (0 to 100) as a bar of barWidth cells.
func UsageBar(pct int) string { return UsageBarW(pct, BarWidth) }

// UsageBarW draws pct (0 to 100) as a bar of bw cells.
func UsageBarW(pct, bw int) string {
	pct = max(0, min(pct, 100))
	if term.FineBars.Load() {
		return term.FineBar(pct, bw)
	}
	n := (pct*bw + 50) / 100
	if pct > 0 && n == 0 {
		n = 1 // any use shows
	}
	return strings.Repeat("█", n) + strings.Repeat("░", bw-n)
}

// CPUBar is the CPU use as a bar and a percentage, plus its colour; "-" and
// dim when the guest did not report.
func CPUBar(v helperipc.VMInfo) (string, string) { return CPUBarW(v, BarWidth) }

// CPUBarW is cpuBar with a bar of bw cells.
func CPUBarW(v helperipc.VMInfo, bw int) (string, string) {
	if v.Stats == nil || v.Stats.CPUPercent < 0 {
		return "-", term.AnsiDim
	}
	p := v.Stats.CPUPercent
	return fmt.Sprintf("%s %3d%%", UsageBarW(p, bw), p), UsageStyle(p)
}

// MemBar is the memory use as a bar and a percentage, plus its colour.
func MemBar(v helperipc.VMInfo) (string, string) { return MemBarW(v, BarWidth) }

// MemBarW is memBar with a bar of bw cells.
func MemBarW(v helperipc.VMInfo, bw int) (string, string) {
	if v.Stats == nil || v.Stats.MemTotalMiB <= 0 {
		return "-", term.AnsiDim
	}
	p := int(v.Stats.MemUsedMiB * 100 / v.Stats.MemTotalMiB)
	return fmt.Sprintf("%s %3d%%", UsageBarW(p, bw), p), UsageStyle(p)
}

// DiskStyle colours the disk cell by its fullest disk.
func DiskStyle(v helperipc.VMInfo) string {
	if v.Stats == nil || (v.Stats.ScratchTotal == 0 && v.Stats.VaultTotal == 0) {
		return term.AnsiDim
	}
	worst := 0
	if t := v.Stats.ScratchTotal; t > 0 {
		worst = int(v.Stats.ScratchUsed * 100 / t)
	}
	if t := v.Stats.VaultTotal; t > 0 {
		worst = max(worst, int(v.Stats.VaultUsed*100/t))
	}
	return UsageStyle(worst)
}

// StateStyle colours a VM state: running green, paused yellow, stopped dim.
func StateStyle(v helperipc.VMInfo) string {
	switch State(v) {
	case helperipc.StatePaused:
		return term.AnsiYellow
	case helperipc.StateStopped:
		return term.AnsiDim
	}
	return term.AnsiGreen
}

// HealthStyle colours health: ok green, starting yellow, no-reply red,
// unknown dim.
func HealthStyle(v helperipc.VMInfo) string {
	switch v.Health {
	case helperipc.HealthOK:
		return term.AnsiGreen
	case helperipc.HealthStarting:
		return term.AnsiYellow
	case "":
		return term.AnsiDim
	}
	return term.AnsiRed
}

// SecurityStyle is green for ok and yellow for anything to look at, red when
// the link to the VM is not secure.
func SecurityStyle(v helperipc.VMInfo) string {
	switch {
	case v.Channel == "plaintext", v.Stats != nil && v.Stats.NetCheck == proto.NetLeak:
		return term.AnsiRed
	case securityPending(v) || len(SecurityIssues(v)) > 0:
		return term.AnsiYellow
	}
	return term.AnsiGreen
}

// Dash shows "-" for an empty cell.
func Dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// SecurityIssues describes each warning shown on the security detail line.
func SecurityIssues(v helperipc.VMInfo) []string {
	var out []string
	for _, check := range SecurityChecks(v) {
		if check.Label != "Recovery" && (check.Style == term.AnsiYellow || check.Style == term.AnsiRed) {
			out = append(out, check.Label+" "+check.Value)
		}
	}
	return out
}

func securityPending(v helperipc.VMInfo) bool {
	return v.Channel == "waiting" || v.TPM == helperipc.TPMWaiting || v.TPM == helperipc.TPMAttached
}

// SecurityCell is the detailed dashboard cell when there is room for it.
func SecurityCell(v helperipc.VMInfo) string {
	is := SecurityIssues(v)
	if len(is) == 0 {
		return SecuritySummary(v)
	}
	for i := range is {
		is[i] = strings.ReplaceAll(is[i], " ", ":")
	}
	return strings.Join(is, ", ")
}

func SecuritySummary(v helperipc.VMInfo) string {
	switch is := SecurityIssues(v); len(is) {
	case 0:
		if securityPending(v) {
			return "Pending"
		}
		return "No alerts"
	case 1:
		return is[0]
	default:
		return fmt.Sprintf("%d alerts", len(is))
	}
}

// psCheck is one security check on a VM's second line.
type psCheck struct{ Label, Value, Style string }

// SecurityChecks lists a running VM's security checks in the order they are
// shown. The network test and inspection appear only when they have a result.
func SecurityChecks(v helperipc.VMInfo) []psCheck {
	channel := psCheck{"Channel", "Unavailable", term.AnsiYellow}
	switch v.Channel {
	case "secure":
		channel.Value, channel.Style = "Secure", term.AnsiGreen
	case "waiting":
		channel.Value, channel.Style = "Pending", term.AnsiDim
	case "plaintext":
		channel.Value, channel.Style = "Plaintext", term.AnsiRed
	case "none":
		channel.Value, channel.Style = "N/A", term.AnsiDim
	}
	if v.NoAgent {
		channel.Value, channel.Style = "N/A", term.AnsiDim
	}
	scratch := psCheck{"Scratch", "N/A", term.AnsiDim}
	switch v.Scratch {
	case helperipc.ScratchEncrypted:
		scratch.Value, scratch.Style = "Encrypted", term.AnsiGreen
	case helperipc.ScratchPlain:
		scratch.Value, scratch.Style = "Plain", term.AnsiYellow
	}
	tpm := psCheck{"TPM", "Unavailable", term.AnsiYellow}
	switch v.TPM {
	case helperipc.TPMMeasured:
		tpm.Value, tpm.Style = "Measured", term.AnsiGreen
	case helperipc.TPMAttached, helperipc.TPMWaiting:
		tpm.Value, tpm.Style = "Pending", term.AnsiDim
	}
	e2eCheck := psCheck{"E2E", "Off", term.AnsiYellow}
	if v.EndToEnd == helperipc.EndToEndOn {
		e2eCheck.Value, e2eCheck.Style = "On", term.AnsiGreen
	} else if v.NoAgent {
		e2eCheck.Value, e2eCheck.Style = "N/A", term.AnsiDim
	}
	// Put image opt-outs first so the visible detail still names them on
	// narrow terminals.
	var out []psCheck
	if len(v.NetworkBlocks) > 0 {
		out = append(out, psCheck{"Network", "Blocked", term.AnsiYellow})
	}
	if slices.Contains(v.ChecksOff, helperipc.CheckDiskHash) {
		out = append(out, psCheck{"Disk Hash", "Off", term.AnsiYellow})
	}
	if slices.Contains(v.ChecksOff, helperipc.CheckRollback) {
		out = append(out, psCheck{"Rollback", "Off", term.AnsiYellow})
	}
	out = append(out, channel, scratch, tpm, e2eCheck)
	if v.Stats != nil {
		switch v.Stats.NetCheck {
		case proto.NetIsolated:
			out = append(out, psCheck{"Net", "Isolated", term.AnsiGreen})
		case proto.NetLeak:
			out = append(out, psCheck{"Net", "Open", term.AnsiRed})
		}
	}
	if v.Inspect != "" {
		style := term.AnsiGreen
		if v.Inspect == helperipc.InspectOff {
			style = term.AnsiYellow
		}
		out = append(out, psCheck{"Inspect", Shown(v.Inspect), style})
	}
	if v.Recovery != "" {
		out = append(out, psCheck{"Recovery", v.Recovery, RecoveryStyle(v.Recovery)})
	}
	return out
}

// RecoveryStyle is the color of the recovery text of a VM: dim if the VM works
// normally again, yellow if the user should read it. The daemon can still run an
// older version than this program, so the text of v0.1.0-alpha.4 counts too.
func RecoveryStyle(message string) string {
	switch message {
	case "The network was reconnected after a restart of the daemon", "Reconnected after daemon restart":
		return term.AnsiDim
	}
	return term.AnsiYellow
}

// ForwardRow is one background forward, as shown by `scuro forward ls`.
type ForwardRow struct {
	Unit   string `json:"unit"`
	Name   string `json:"vm"`
	Port   string `json:"port"`
	State  string `json:"state"`
	Listen string `json:"listen"`
	Key    string `json:"key_file"`
	// NeedsKey: the forward asks each request for its key. It is nil when
	// systemd did not say how the forward was started.
	NeedsKey *bool `json:"-"`
}

// ForwardState is how the state of a forward's unit reads on screen: Active
// while it runs, else the words of systemd.
func ForwardState(s string) string {
	if s == "active/running" {
		return "Active"
	}
	return Shown(s)
}

// ParseForwardUnits reads `systemctl --user list-units --plain --no-legend`
// lines for scuro-forward-NAME-PORT.service units.
func ParseForwardUnits(out string) []ForwardRow {
	var rows []ForwardRow
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || !strings.HasPrefix(f[0], "scuro-forward-") || !strings.HasSuffix(f[0], ".service") {
			continue
		}
		base := strings.TrimSuffix(strings.TrimPrefix(f[0], "scuro-forward-"), ".service")
		i := strings.LastIndex(base, "-")
		if i < 1 {
			continue
		}
		rows = append(rows, ForwardRow{Unit: f[0], Name: base[:i], Port: base[i+1:], State: f[2] + "/" + f[3], Listen: "-", Key: "-"})
	}
	return rows
}

// ListenFromExecStart finds the -listen address in `systemctl show -p ExecStart` output.
func ListenFromExecStart(s string) string { return flagFromExecStart(s, "-listen") }

// KeyFileFromExecStart finds the -key-file path in the same output. A forward
// started with -raw has none worth reading, but the flag is still passed.
func KeyFileFromExecStart(s string) string { return flagFromExecStart(s, "-key-file") }

func flagFromExecStart(s, flag string) string {
	argv := execStartArgs(s)
	i := slices.Index(argv, flag)
	if i < 0 || i+1 >= len(argv) {
		return ""
	}
	// An older systemd does not quote a value with a space, so the value goes
	// on to the next flag.
	value := argv[i+1]
	for _, w := range argv[i+2:] {
		if strings.HasPrefix(w, "-") {
			break
		}
		value += " " + w
	}
	return value
}

// execStartArgs splits the command line in `systemctl show -p ExecStart`
// output, where systemd quotes a word as a shell would.
func execStartArgs(s string) []string {
	_, s, ok := strings.Cut(s, "argv[]=")
	if !ok {
		return nil
	}
	s, _, _ = strings.Cut(s, " ; ignore_errors=")
	s = strings.TrimSuffix(strings.TrimSpace(s), " }")
	var out []string
	var word strings.Builder
	in, quoted := false, false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"':
			quoted, in = !quoted, true
		case c == '\\' && i+1 < len(s):
			i++
			word.WriteByte(s[i])
			in = true
		case c == ' ' && !quoted:
			if in {
				out = append(out, word.String())
				word.Reset()
				in = false
			}
		default:
			word.WriteByte(c)
			in = true
		}
	}
	if in {
		out = append(out, word.String())
	}
	return out
}

// parseShow reads the Id and ExecStart of several units from `systemctl show`
// output, by unit.
func parseShow(out string) map[string]string {
	start := map[string]string{}
	for block := range strings.SplitSeq(out, "\n\n") {
		var id, exec string
		for line := range strings.Lines(block) {
			line = strings.TrimSuffix(line, "\n")
			if v, ok := strings.CutPrefix(line, "Id="); ok {
				id = v
			} else if v, ok := strings.CutPrefix(line, "ExecStart="); ok {
				exec = v
			}
		}
		if id != "" {
			start[id] = exec
		}
	}
	return start
}

// ErrNoUserSession: background forwards run in the systemd user session of an
// account, which only a direct login has.
var ErrNoUserSession = errors.New("this login has no systemd user session")

var systemctl = "/usr/bin/systemctl" // tests replace it

// userSystemctl returns what systemctl says of the user's own units. The error
// has the reason in words, because systemctl itself only fails with status 1.
func userSystemctl(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, systemctl, append([]string{"--user"}, args...)...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	out, err := cmd.Output()
	if err == nil {
		return string(out), nil
	}
	if ctx.Err() != nil {
		return "", errors.New("the systemd user session does not answer")
	}
	if errors.Is(err, fs.ErrNotExist) {
		return "", errors.New("systemctl is not installed")
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return "", err
	}
	said, _, _ := strings.Cut(strings.TrimSpace(string(exit.Stderr)), "\n")
	switch {
	case strings.Contains(said, "Failed to connect to"), strings.Contains(said, "XDG_RUNTIME_DIR"):
		return "", ErrNoUserSession
	case said != "":
		return "", errors.New(term.Clean(said))
	}
	return "", fmt.Errorf("systemctl failed: %w", err)
}

func ListForwardUnits(ctx context.Context) ([]ForwardRow, error) {
	out, err := userSystemctl(ctx, "list-units", "scuro-forward-*", "--all", "--plain", "--no-pager", "--no-legend")
	if err != nil {
		return nil, err
	}
	return ParseForwardUnits(out), nil
}

// forwardListLimit is how long the user's systemd may take to list the forwards.
const forwardListLimit = 5 * time.Second

// ErrForwardAddresses comes with a complete list of forwards when systemd did
// not say how they were started: where they listen and which key they ask for.
type ErrForwardAddresses struct{ Err error }

func (e ErrForwardAddresses) Error() string {
	return "the addresses and keys of the forwards could not be read: " + e.Err.Error()
}
func (e ErrForwardAddresses) Unwrap() error { return e.Err }

// OnlyAddressesMissing reports whether the list that came with err is complete
// apart from the addresses and keys.
func OnlyAddressesMissing(err error) bool {
	var partial ErrForwardAddresses
	return errors.As(err, &partial)
}

// ListForwards returns the background forwards of the current user, with the
// address each listens on. The list is also valid with ErrForwardAddresses.
func ListForwards() ([]ForwardRow, error) {
	ctx, cancel := context.WithTimeout(context.Background(), forwardListLimit)
	defer cancel()
	rows, err := ListForwardUnits(ctx)
	if err != nil || len(rows) == 0 {
		return rows, err
	}
	argv := []string{"show", "-p", "Id", "-p", "ExecStart", "--"}
	for _, r := range rows {
		argv = append(argv, r.Unit)
	}
	out, err := userSystemctl(ctx, argv...)
	if err != nil {
		return rows, ErrForwardAddresses{err}
	}
	start := parseShow(out)
	for i := range rows {
		rows[i].ReadExecStart(start[rows[i].Unit])
	}
	return rows, nil
}

// ReadExecStart adds what `systemctl show -p ExecStart` says of the forward.
func (r *ForwardRow) ReadExecStart(s string) {
	argv := execStartArgs(s)
	if len(argv) == 0 {
		return
	}
	if l := ListenFromExecStart(s); l != "" {
		r.Listen = l
	}
	// A -raw forward has no key and never writes the file.
	needs := !slices.Contains(argv, "-raw")
	r.NeedsKey = &needs
	if k := KeyFileFromExecStart(s); k != "" && needs {
		r.Key = k
	}
}
