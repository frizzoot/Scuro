package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"os/user"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/term"
)

var secretUsage = usageOf("secret")

func SecretCmd(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && (args[0] == "set" || args[0] == "ls") {
		return typedSecretCmd(args, stdout, stderr)
	}
	if len(args) > 0 && args[0] == "reset" {
		return secretReset(args[1:], os.Stdin, stdout, stderr)
	}
	switch {
	case len(args) > 0 && args[0] == "rm":
		rest, yes := takeYes(args[1:])
		if len(rest) != 1 || strings.HasPrefix(rest[0], "-") {
			fmt.Fprint(stderr, secretUsage)
			return 2
		}
		args = []string{"rm", rest[0]}
		if !yes {
			// The VMs that use the secret are named in the question, as in the dashboard.
			var usedBy []string
			if list, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpSecretListTyped}); err == nil && list.Error == "" {
				for _, s := range list.TypedSecrets {
					if s.Name == args[1] {
						usedBy = s.UsedBy
					}
				}
			}
			if ok, code := confirmChange(os.Stdin, stdout, stderr, false, "the secret "+args[1], app.ChangeRemoveSecret(args[1], usedBy).Question); !ok {
				return code
			}
		}
		resp, err := app.DaemonCall(app.ChangeRemoveSecret(args[1], nil).Req)
		if err != nil {
			app.DaemonUnreachable(stderr, err)
			return 1
		}
		if resp.Error != "" {
			term.UIErr(stderr, resp.Error, "List secrets: scuro secret ls")
			return 1
		}
		term.UIOK(stdout, "Removed the secret %s", args[1])
		return 0
	}
	fmt.Fprint(stderr, secretUsage)
	return 2
}

// secretReset handles `scuro secret reset`: root removes every secret and starts
// a new store. It is the way out of a store that is locked after a change of
// the Secure Boot settings, whose key cannot be had again.
func secretReset(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	yes := false
	for _, a := range args {
		if a != "-y" && a != "-yes" {
			fmt.Fprint(stderr, secretUsage)
			return 2
		}
		yes = true
	}
	if os.Geteuid() != 0 {
		term.UIErr(stderr, "Only root may reset the secret store", "Run it with: sudo scuro secret reset")
		return 1
	}
	list, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpSecretListTyped})
	if err != nil {
		app.DaemonUnreachable(stderr, err)
		return 1
	}
	if list.Error != "" {
		term.UIErr(stderr, list.Error)
		return 1
	}
	if !yes {
		if !canPrompt(stdout) {
			term.UIErr(stderr, "This removes every secret permanently. Run it in a terminal to confirm, or add -y")
			return 2
		}
		// The reset removes every secret file, also one the listing could not read.
		question := fmt.Sprintf("Remove every secret file, including the %d listed, and start a new store? They cannot be recovered.", len(list.TypedSecrets))
		if list.SecretsLocked {
			term.UIWarn(stdout, "The secret store is locked. Its key cannot be opened again on this host")
		}
		if !confirmYes(stdin, stdout, question) {
			term.UINote(stdout, "Nothing was removed")
			return 0
		}
	}
	resp, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpSecretReset})
	if err != nil {
		app.DaemonUnreachable(stderr, err)
		return 1
	}
	if resp.Error != "" {
		term.UIErr(stderr, resp.Error)
		return 1
	}
	term.UIOK(stdout, "Started a new secret store")
	if r := resp.SecretsReset; r != nil {
		term.UIRows(stdout, [2]string{"Removed", fmt.Sprint(r.Removed)}, [2]string{"Protection", app.SecretProtectionLabel(r.Sealed, false)})
	}
	term.UINote(stdout, "Set the secrets again with scuro secret set. Running VMs that use one keep their copy until they restart")
	return 0
}

// secretsLockedNotice says what a locked store means and the two ways out.
func secretsLockedNotice(w io.Writer) {
	term.UIWarn(w, "The secret store is locked. The Secure Boot settings or the TPM changed since the secrets were saved. VMs that use a secret cannot start")
	doctorHint(w, "Put the Secure Boot settings back, or start a new store with: sudo scuro secret reset")
}

// readSecret reads the value from a terminal without echo, or from stdin.
func readSecret(name string, stderr io.Writer) (string, error) {
	in := app.SecretInput
	if f, ok := in.(*os.File); ok {
		if fi, err := f.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			return readSecretTTY(name, f, stderr)
		}
	}
	b, err := io.ReadAll(io.LimitReader(in, daemon.MaxSecretBytes+3))
	if err != nil {
		return "", err
	}
	return cleanSecret(name, string(b))
}

// trimLineBreak removes the one line break that echo or an editor leaves at the end.
func trimLineBreak(s string) string {
	return strings.TrimSuffix(strings.TrimSuffix(s, "\n"), "\r")
}

func cleanSecret(name, s string) (string, error) {
	v := trimLineBreak(s)
	if v == "" {
		return "", errors.New("no value given: pipe it in, for example: printf %s \"$TOKEN\" | scuro secret set " + name)
	}
	return v, nil
}

// readSecretTTY reads one line from the terminal f with typing hidden. It puts
// the terminal in character mode and ends the value at Enter (CR or LF) or
// Ctrl-D, so it does not depend on how the terminal translates Enter. The
// terminal's old settings come back on return and on Ctrl-C.
func readSecretTTY(name string, f *os.File, stderr io.Writer) (string, error) {
	return readSecretTTYPrompt("Value for secret "+name+" (hidden, then Enter): ", f, stderr)
}

func readSecretTTYPrompt(prompt string, f *os.File, stderr io.Writer) (string, error) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	restore, err := term.MakeRaw(int(f.Fd()))
	if err != nil {
		return "", errors.New("could not hide typing. Use a protected input file instead")
	}
	defer func() {
		restore()
		fmt.Fprintln(stderr)
	}()
	fmt.Fprint(stderr, prompt)

	var buf []byte
	defer func() {
		for i := range buf {
			buf[i] = 0
		}
	}()
	finish := func() (string, error) {
		if len(buf) == 0 {
			return "", errors.New("no value entered. Nothing was saved")
		}
		return string(buf), nil
	}
	one := make([]byte, 1)
	for {
		if ctx.Err() != nil {
			return "", errors.New("secret entry cancelled")
		}
		n, err := term.ReadInput(f, one)
		if n == 1 {
			switch c := one[0]; c {
			case '\r', '\n', 4:
				return finish()
			case 3:
				return "", errors.New("secret entry cancelled")
			case 0x7f, 8:
				if len(buf) > 0 {
					_, size := utf8.DecodeLastRune(buf)
					for i := len(buf) - size; i < len(buf); i++ {
						buf[i] = 0
					}
					buf = buf[:len(buf)-size]
				}
			default:
				if len(buf) >= daemon.MaxSecretBytes {
					return "", errors.New("secret exceeds the input limit")
				}
				buf = append(buf, c)
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return "", err
		}
	}
	return finish()
}

// writeSecrets prints the secret list: names, types and saved versions, never values.
func writeSecrets(w io.Writer, ss []helperipc.TypedSecretInfo) {
	t := term.NewTable("NAME", "TYPE", "SIZE", "OWNER", "SET", "VERSION", "PROTECTION")
	for _, s := range ss {
		owner := "uid " + strconv.Itoa(s.OwnerUID)
		if u, err := user.LookupId(strconv.Itoa(s.OwnerUID)); err == nil {
			owner = u.Username
		}
		prot := app.SecretProtectionLabel(s.Sealed, s.Locked)
		size := fmt.Sprintf("%d bytes", s.Bytes)
		if s.Bytes == 0 {
			size = "-" // sealed and the store is not open: the size is not known
		}
		rev := strconv.FormatUint(s.Revision, 10)
		t.Add(s.Name, s.Type.Label(), size, owner, time.Unix(s.Set, 0).Format("2006-01-02 15:04"), rev, prot)
	}
	t.Print(w)
}
