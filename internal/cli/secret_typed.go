package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"scuro/internal/app"
	"scuro/internal/credential"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/secret"
	"scuro/internal/term"
)

func typedSecretCmd(args []string, stdout, stderr io.Writer) int {
	bad := func(msg string) int { term.UIErr(stderr, msg); return 1 }
	misuse := func(msg string) int { term.UIErr(stderr, msg); return 2 }
	fs := flag.NewFlagSet("secret", flag.ContinueOnError)
	// Flag errors can contain argv text. Never echo an accidentally supplied
	// credential argument; usage contains only the supported option names.
	fs.SetOutput(io.Discard)
	if args[0] == "ls" {
		// -typed is accepted and ignored: the list always shows types.
		fs.Bool("typed", false, "")
		asJSON := fs.Bool("json", false, "")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
			fmt.Fprint(stderr, SynopsisOf("secret ls"))
			return 2
		}
		r, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpSecretListTyped})
		if err != nil {
			app.DaemonUnreachable(stderr, err)
			return 1
		}
		if r.Error != "" {
			return bad(r.Error)
		}
		reportUnread(r, stderr)
		if *asJSON {
			return writeJSONObject(stdout, stderr, map[string]any{"secrets": orEmpty(r.TypedSecrets), "locked": r.SecretsLocked})
		}
		writeSecrets(stdout, r.TypedSecrets)
		if len(r.TypedSecrets) == 0 && !r.SecretsLocked && len(r.Unread) == 0 {
			term.UINote(stderr, "No secrets stored")
		}
		if r.SecretsLocked {
			secretsLockedNotice(stderr)
		}
		return 0
	}
	name, opts, ok := secretSetArgs(args[1:])
	if !ok || !policy.ValidName(name) {
		return misuse("a valid secret name is required")
	}
	kind := fs.String("type", "", "")
	rawFile := fs.String("file", "", "")
	jsonFile := fs.String("json", "", "")
	revision := fs.Uint64("if-revision", 0, "")
	if fs.Parse(opts) != nil || fs.NArg() != 0 {
		return misuse("invalid secret options; values must come from hidden input, stdin or a file")
	}
	req := helperipc.Request{Name: name}
	var p credential.Record
	var err error
	if *jsonFile != "" {
		if *rawFile != "" || *kind != "" {
			return misuse("-json cannot be combined with -file or -type")
		}
		var data []byte
		data, err = readCredentialFile(*jsonFile, credential.MaxEncodedBytes)
		if err == nil {
			p, err = credential.Parse(data)
		}
		secret.Wipe(data)
	} else {
		if *kind == "" {
			*kind = "general" // plain `secret set NAME` stores one General value
		}
		selected := credential.UserKind(*kind)
		if !selected.Supported() {
			return misuse("-type must be general, api_key, or login")
		}
		var value string
		if selected == credential.UsernamePassword {
			if *rawFile != "" {
				return misuse("use -json FILE to import separate username and password fields")
			}
			p, err = readUsernamePassword(name, stderr)
		} else if *rawFile != "" {
			var data []byte
			data, err = readCredentialFile(*rawFile, credential.MaxScalarBytes)
			value = trimLineBreak(string(data))
			secret.Wipe(data)
			if err == nil && value == "" {
				err = errors.New("the file holds no value")
			}
		} else {
			value, err = readSecret(name, stderr)
		}
		if err == nil && selected != credential.UsernamePassword {
			p, err = credential.NewScalar(selected, value)
		}
	}
	if err != nil {
		return bad(err.Error())
	}
	req.Op, req.Credential, req.SecretRevision = helperipc.OpSecretSetTyped, &p, *revision
	r, err := app.DaemonCall(req)
	if err != nil {
		app.DaemonUnreachable(stderr, err)
		return 1
	}
	if r.Error != "" {
		return bad(r.Error)
	}
	term.UIOK(stdout, "Saved the secret %s", name)
	if req.Credential != nil && req.Credential.Type == credential.UsernamePassword {
		term.UINote(stdout, "This login stays on this host. The next HTTP Basic request uses the saved details")
	} else {
		term.UINote(stdout, "The next request uses the saved value. VMs holding their own copy need a restart")
	}
	return 0
}

func readUsernamePassword(name string, stderr io.Writer) (credential.Record, error) {
	f, ok := app.SecretInput.(*os.File)
	if !ok || !term.IsTTY(f) {
		return credential.Record{}, errors.New("the Login prompts need an interactive terminal. For scripts use -json FILE or -json -")
	}
	// Read canonical input without buffering the following password.
	fmt.Fprintf(stderr, "Username for %s: ", name)
	var username []byte
	var one [1]byte
	tooLong := false
	for {
		n, err := f.Read(one[:])
		if err != nil || n == 0 {
			secret.Wipe(username)
			return credential.Record{}, errors.New("could not read the username")
		}
		if one[0] == '\n' || one[0] == '\r' {
			break
		}
		if len(username) < credential.MaxScalarBytes {
			username = append(username, one[0])
		} else {
			tooLong = true
		}
	}
	defer secret.Wipe(username)
	if tooLong {
		return credential.Record{}, errors.New("the username is too long")
	}
	if _, err := credential.NewUsernamePassword(string(username), "p"); err != nil {
		return credential.Record{}, errors.New("enter a username on one line without a colon")
	}
	password, err := readSecretTTYPrompt("Password for "+name+" (hidden): ", f, stderr)
	if err != nil {
		return credential.Record{}, err
	}
	return credential.NewUsernamePassword(string(username), password)
}

func readCredentialFile(path string, max int) ([]byte, error) {
	in := app.SecretInput
	if path == "-" {
		if f, ok := in.(*os.File); ok {
			if st, err := f.Stat(); err != nil || st.Mode()&os.ModeCharDevice != 0 {
				return nil, errors.New("pipe credential input or use a file. Terminal file input is disabled")
			}
		}
	} else {
		fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if err != nil {
			return nil, errors.New("could not open credential file (use a readable regular file, not a symlink)")
		}
		f := os.NewFile(uintptr(fd), "credential input")
		defer f.Close()
		st, err := f.Stat()
		if err != nil || !st.Mode().IsRegular() {
			return nil, errors.New("credential input must be a regular file")
		}
		in = f
	}
	data, err := io.ReadAll(io.LimitReader(in, int64(max)+1))
	if err != nil {
		secret.Wipe(data)
		return nil, errors.New("could not read credential input")
	}
	if len(data) > max {
		secret.Wipe(data)
		return nil, errors.New("credential input exceeds its size limit")
	}
	return data, nil
}

// secretSetArgs splits the words after "secret set" into the one name and the
// options, so the name may come before, between or after them like for every
// other command. Every option of secret set takes a value, which may be "-".
func secretSetArgs(words []string) (name string, opts []string, ok bool) {
	for i := 0; i < len(words); i++ {
		a := words[i]
		switch {
		case a == "--":
			for _, w := range words[i+1:] {
				if name != "" {
					return "", nil, false
				}
				name = w
			}
			return name, opts, name != ""
		case len(a) > 1 && a[0] == '-':
			opts = append(opts, a)
			if !strings.Contains(a, "=") && i+1 < len(words) {
				opts = append(opts, words[i+1])
				i++
			}
		case name != "":
			return "", nil, false
		default:
			name = a
		}
	}
	return name, opts, name != ""
}
