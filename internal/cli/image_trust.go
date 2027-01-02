package cli

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"scuro/internal/app"
	"scuro/internal/helper"
	"scuro/internal/helperipc"
	"scuro/internal/imagesig"
	"scuro/internal/term"
)

type localSigner struct {
	public                                  imagesig.PublicKey
	id, account, destination                string
	keys                                    []imagesig.PublicKey
	hasPrivate, hasPublic, matches, trusted bool
	problem                                 string
}

func inspectSigner(dir, publicPath, store, account, name string, requireRoot bool) (localSigner, error) {
	var s localSigner
	file, err := helper.LocalKeyFile(account)
	if err != nil {
		return s, err
	}
	// A broken host store must fail the query even before local key setup.
	s.keys, err = helper.ReadImageKeys(store, requireRoot)
	if err != nil {
		return s, err
	}
	s.account = account
	s.destination = filepath.Join(store, file)
	privPath := filepath.Join(dir, keyFile)
	fi, privErr := os.Lstat(privPath)
	s.hasPrivate = !errors.Is(privErr, os.ErrNotExist)
	publicInfo, pubErr := os.Lstat(publicPath)
	s.hasPublic = !errors.Is(pubErr, os.ErrNotExist)
	if !s.hasPrivate && !s.hasPublic {
		s.problem = "missing"
		return s, nil
	}
	if !s.hasPrivate {
		s.problem = "missing_private"
		return s, nil
	}
	if privErr != nil || !fi.Mode().IsRegular() {
		s.problem = "invalid_private"
		return s, nil
	}
	priv, err := loadSigningKey(privPath)
	if err != nil {
		s.problem = "invalid_private"
		return s, nil
	}
	defer priv.Destroy()
	s.id = priv.Public().ID
	if name != "" {
		s.trusted = trustedForImage(priv, s.keys, name)
	}
	if pubErr == nil && publicInfo.Mode().IsRegular() {
		s.public, pubErr = imagesig.ReadPublicFile(publicPath)
	}
	s.matches = pubErr == nil && s.public.ID == s.id
	switch {
	case !s.hasPublic:
		s.problem = "missing_public"
	case pubErr != nil || !publicInfo.Mode().IsRegular():
		s.problem = "invalid_public"
	case !s.matches:
		s.problem = "mismatch"
	case s.public.VolumeOnly || (name != "" && !s.public.Allows(name)):
		s.problem = "restricted"
	}
	return s, nil
}

func currentSigner(pub, name string) (localSigner, error) {
	if os.Getuid() == 0 || os.Geteuid() != os.Getuid() {
		return localSigner{}, errors.New("run this command as your regular user, without sudo")
	}
	u, err := user.LookupId(strconv.Itoa(os.Getuid()))
	if err != nil {
		return localSigner{}, err
	}
	dir := app.DefaultKeyDir()
	if dir == "" {
		return localSigner{}, errors.New("cannot find your Scuro key directory")
	}
	if pub == "" {
		pub = filepath.Join(dir, pubFile)
	} else if _, err := os.Lstat(pub); err != nil {
		return localSigner{}, err
	}
	return inspectSigner(dir, pub, helperipc.DefaultImageKeysDir, u.Username, name, true)
}

// occupied reports whether the file of this account holds something other than
// a grant of this key that can get more names.
func (s localSigner) occupied() (bool, error) {
	_, err := os.Lstat(s.destination)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil && len(s.granted()) == 0, err
}

// granted returns the names that the file of this account trusts this key for.
func (s localSigner) granted() []string {
	key, err := imagesig.ReadPublicFile(s.destination)
	if err != nil || key.ID != s.id || key.VolumeOnly {
		return nil
	}
	return key.Scope
}

func (s localSigner) status(name string) (state, next, action string, err error) {
	switch s.problem {
	case "missing":
		return s.problem, "scuro image keygen", "Make a signing key pair", nil
	case "missing_private", "invalid_private":
		return s.problem, "", "Check access to image-signing.key or restore the original private key", nil
	case "missing_public":
		return s.problem, "", "Restore the matching image-signing.pub, then run the command again", nil
	case "invalid_public", "mismatch":
		return s.problem, "", "Use a public key file that matches your default image-signing.key", nil
	case "restricted":
		return s.problem, "", "This public key has a scope, and this image name is not in it", nil
	}
	if s.trusted {
		return "ready", "", "The host trusts this signing key for " + name, nil
	}
	occupied, err := s.occupied()
	if err != nil {
		return "", "", "", err
	}
	if occupied {
		action := "Another file is in the place of this key. Check " + s.destination + " as root first"
		if key, err := imagesig.ReadPublicFile(s.destination); err == nil && key.ID != s.id {
			action = s.destination + " holds another key. If it is your old key, run scuro image replace-key -old " + key.ID
		}
		return "conflict", "", action, nil
	}
	return "untrusted", "scuro image trust-local -scope " + name, "Check the key, then let this host trust it for " + name, nil
}

func imageKeyStatus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("image key-status", flag.ContinueOnError)
	fs.Usage = flagUsage(fs, stderr)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "image name")
	json := fs.Bool("json", false, "print JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || !helperipc.ValidImageName(*name) {
		fmt.Fprint(stderr, usageOf("image key-status"))
		return 2
	}
	s, err := currentSigner("", *name)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	return s.writeStatus(*name, *json, stdout, stderr)
}

func (s localSigner) writeStatus(name string, json bool, stdout, stderr io.Writer) int {
	state, next, action, err := s.status(name)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	if json {
		return writeJSONObject(stdout, stderr, map[string]any{
			"name": name, "state": state, "signer_id": s.id, "has_private_key": s.hasPrivate,
			"has_public_key": s.hasPublic, "key_pair_matches": s.matches,
			"trusted_for_name": s.trusted, "next_command": next, "action": action,
		})
	}
	term.UIRows(stdout, [2]string{"Image", name}, [2]string{"State", state}, [2]string{"Signer", s.id})
	term.UINote(stdout, "%s", action)
	if next != "" {
		fmt.Fprintln(stdout, "  "+next)
	}
	return 0
}

func imageTrustLocal(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("image trust-local", flag.ContinueOnError)
	fs.Usage = flagUsage(fs, stderr)
	fs.SetOutput(stderr)
	var scopes stringList
	fs.Var(&scopes, "scope", "exact name or prefix ending in * (repeatable)")
	pub := fs.String("key", "", "public file matching your local signing key")
	dry := fs.Bool("dry-run", false, "show what would be trusted, and install nothing")
	check := fs.Bool("check", false, "check if the host already trusts the key for these names, and install nothing")
	if err := fs.Parse(args); err != nil {
		return flag.ErrHelp
	}
	if fs.NArg() != 0 || len(scopes) == 0 || (*check && *dry) {
		fmt.Fprint(stderr, usageOf("image trust-local"))
		return flag.ErrHelp
	}
	if err := helper.ValidateLocalScopes(scopes); err != nil {
		return err
	}
	s, err := currentSigner(*pub, "")
	if err != nil {
		return err
	}
	return s.enroll(scopes, *dry, *check, stdout, stderr)
}

func (s localSigner) enroll(scopes []string, dry, check bool, out, stderr io.Writer) error {
	if s.problem != "" {
		_, next, action, _ := s.status("")
		if next != "" {
			return fmt.Errorf("%s with %s", action, next)
		}
		return errors.New(action)
	}
	// One file per account: the names that it has now stay in it.
	grant := s.granted()
	for _, scope := range scopes {
		if !(imagesig.PublicKey{Scope: grant}).Allows(scope) || len(grant) == 0 {
			grant = append(grant, scope)
		}
	}
	data, err := helper.ScopedImageKey(s.public, grant)
	if err != nil {
		return err
	}
	term.UIRows(out, [2]string{"Signer", s.id}, [2]string{"Destination", s.destination})
	fmt.Fprintln(out, "  scope "+strings.Join(grant, " "))
	term.UINote(out, "The host then accepts images and read-only volumes with these names from this key, for all users. Names that were trusted before stay trusted.")
	covered := make(map[string]bool)
	for _, key := range s.keys {
		if key.VolumeOnly {
			if key.ID == s.id {
				term.UIWarn(out, "The host trusts this key only for read-only volumes, not for images.")
			}
			continue
		}
		if key.ID == s.id {
			names := "all names"
			if len(key.Scope) > 0 {
				names = "scope " + strings.Join(key.Scope, " ")
			}
			term.UINote(out, "The host already trusts this key for: %s", names)
			for _, scope := range scopes {
				covered[scope] = covered[scope] || key.Allows(scope)
			}
		} else if overlaps(key, scopes) {
			term.UIWarn(out, "The host also trusts another key for some or all of these names: %s", key.ID)
		}
	}
	all := true
	for _, scope := range scopes {
		all = all && covered[scope]
	}
	if all {
		term.UIOK(out, "The host already trusts this key for all of these names. Nothing was changed")
		return nil
	}
	if check {
		return errors.New("the host does not trust this key for all of these names")
	}
	if exists, err := s.occupied(); err != nil {
		return err
	} else if exists {
		_, _, action, err := s.status(scopes[0])
		if err != nil {
			return err
		}
		return fmt.Errorf("%s. Nothing was changed", action)
	}
	if dry {
		term.UINote(out, "Nothing was installed.")
		return nil
	}
	if err := confirmLocalKey(os.Stdin, out, canPrompt(out)); err != nil {
		return err
	}
	program, err := installedHelper()
	if err != nil {
		return err
	}
	cmd := exec.Command("/usr/bin/sudo", program, "trust-local", s.account)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(data), out, stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("install public key: %w", err)
	}
	term.UIOK(out, "Installed %s", s.destination)
	return nil
}

func confirmLocalKey(in io.Reader, out io.Writer, interactive bool) error {
	if !interactive {
		return errors.New("the confirmation needs a terminal. Nothing was changed")
	}
	if !confirmYes(in, out, "Trust this key on this host for the names above?") {
		return errors.New("cancelled. Nothing was changed")
	}
	return nil
}

func overlaps(key imagesig.PublicKey, scopes []string) bool {
	request := imagesig.PublicKey{Scope: scopes}
	for _, scope := range scopes {
		if key.Allows(scope) {
			return true
		}
	}
	for _, scope := range key.Scope {
		if request.Allows(scope) {
			return true
		}
	}
	return false
}
