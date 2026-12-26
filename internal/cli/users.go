package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"scuro/internal/daemon"
	"scuro/internal/term"
)

var usersUsage = usageOf("user")

// usersFile is the daemon's list; a variable so tests can use their own.
var usersFile = daemon.DefaultUsersFile

// usersEuid is the effective uid; a variable so tests can act as root.
var usersEuid = os.Geteuid

// userRow is one allowed user, by uid and, when the host knows it, name.
type userRow struct {
	UID  int    `json:"uid"`
	Name string `json:"name,omitempty"`
}

func userName(uid int) string {
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		return u.Username
	}
	return ""
}

// lookupUser takes a name or a uid and returns the uid.
func lookupUser(s string) (int, error) {
	if _, err := strconv.Atoi(s); err == nil {
		return daemon.ParseUserID(s)
	}
	u, err := user.Lookup(s)
	if err != nil {
		return 0, fmt.Errorf("no user called %s on this host", s)
	}
	return daemon.ParseUserID(u.Uid)
}

// readUsers reads the list; a missing file is an empty list.
func readUsers() ([]int, error) {
	f, err := os.OpenFile(usersFile, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("users file must be a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, daemon.MaxUsersFile+1))
	if err != nil {
		return nil, err
	}
	return daemon.ParseUsers(data)
}

func lockUsers() (*os.File, error) {
	dir := filepath.Dir(usersFile)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() || st.Mode().Perm()&0o022 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("users directory must belong to the administrator and not be writable by others")
	}
	f, err := os.OpenFile(usersFile+".lock", os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	st, err = f.Stat()
	if err == nil && (!st.Mode().IsRegular() || st.Mode().Perm()&0o022 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid())) {
		err = errors.New("users lock must be an administrator-owned regular file")
	}
	if err == nil {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// writeUsers replaces the list, root-owned and readable by all, with each
// user's name as a note.
func writeUsers(uids []int) error {
	var b strings.Builder
	b.WriteString("# Users who may run scuro, one uid per line. Change with: sudo scuro user add|rm USER\n")
	for _, n := range uids {
		if name := userName(n); name != "" {
			fmt.Fprintf(&b, "%d  # %s\n", n, name)
		} else {
			fmt.Fprintf(&b, "%d\n", n)
		}
	}
	if _, err := daemon.ParseUsers([]byte(b.String())); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(usersFile), ".users-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.WriteString(b.String())
	if err == nil {
		err = tmp.Chmod(0o644)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), usersFile); err != nil {
		return err
	}
	return syncDir(filepath.Dir(usersFile))
}

func usersCmd(args []string, stdout, stderr io.Writer) int {
	args, asJSON := jsonFlag(args)
	switch {
	case len(args) == 1 && args[0] == "ls":
		return usersList(stdout, stderr, asJSON)
	case len(args) == 2 && args[0] == "init" && args[1] == "--help":
		fmt.Fprintln(stdout, "Usage: sudo scuro user init UID... (seed the installer allowlist once)")
		return 0
	case len(args) >= 2 && (args[0] == "add" || args[0] == "rm" || args[0] == "init"):
		return usersChange(args[0], args[1:], stdout, stderr)
	case len(args) == 1 && (args[0] == "-h" || args[0] == "help"):
		fmt.Fprint(stdout, usersUsage)
		return 0
	}
	fmt.Fprint(stderr, usersUsage)
	return 2
}

func usersList(stdout, stderr io.Writer, asJSON bool) int {
	uids, err := readUsers()
	if err != nil {
		term.UIErr(stderr, fmt.Sprintf("Cannot read %s: %v", usersFile, err))
		return 1
	}
	rows := []userRow{}
	for _, n := range uids {
		rows = append(rows, userRow{UID: n, Name: userName(n)})
	}
	if asJSON {
		return writeJSON(stdout, stderr, "users", rows)
	}
	if len(rows) == 0 {
		term.UINote(stdout, "Only root can run scuro")
		return 0
	}
	table := [][2]string{}
	for _, r := range rows {
		name := r.Name
		if name == "" {
			name = "-"
		}
		table = append(table, [2]string{name, strconv.Itoa(r.UID)})
	}
	fmt.Fprintf(stdout, "%-*s  %s\n", nameWidth(table), "USER", "UID")
	for _, r := range table {
		fmt.Fprintf(stdout, "%-*s  %s\n", nameWidth(table), r[0], r[1])
	}
	return 0
}

func nameWidth(rows [][2]string) int {
	w := len("USER")
	for _, r := range rows {
		w = max(w, len(r[0]))
	}
	return w
}

func usersChange(verb string, names []string, stdout, stderr io.Writer) int {
	if usersEuid() != 0 {
		term.UIErr(stderr, "Changing who may run scuro needs an administrator", "Run: sudo scuro user "+verb+" "+strings.Join(names, " "))
		return 1
	}
	lock, err := lockUsers()
	if err != nil {
		term.UIErr(stderr, fmt.Sprintf("Cannot lock %s: %v", usersFile, err))
		return 1
	}
	defer lock.Close()
	st, err := os.Lstat(usersFile)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	if st != nil && (!st.Mode().IsRegular() || st.Mode().Perm()&0o022 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid())) {
		term.UIErr(stderr, "The users file must belong to the administrator and be writable only by the administrator")
		return 1
	}
	uids, err := readUsers()
	if err != nil {
		term.UIErr(stderr, fmt.Sprintf("Cannot read %s: %v", usersFile, err))
		return 1
	}
	initializing := verb == "init"
	if initializing {
		// An existing list is authoritative, even if an administrator removed
		// the installing account.
		if st != nil {
			return 0
		}
		verb = "add"
	}
	// Messages end with the names: the output capitalizes the first
	// letter, and user names are case-sensitive.
	var changed []string
	for _, s := range names {
		n, err := lookupUser(s)
		if err != nil {
			term.UIErr(stderr, term.ErrText(err))
			return 1
		}
		label := s
		if name := userName(n); name != "" && name != s {
			label = name + " (" + s + ")"
		}
		has := slices.Contains(uids, n)
		switch {
		case verb == "add" && n == 0:
			term.UINote(stdout, "Root can always run scuro")
		case verb == "add" && !has:
			uids = append(uids, n)
			changed = append(changed, label)
		case verb == "rm" && has:
			uids = slices.DeleteFunc(uids, func(x int) bool { return x == n })
			changed = append(changed, label)
		case verb == "add":
			term.UINote(stdout, "Already allowed: %s", label)
		default:
			term.UINote(stdout, "Not on the list: %s", label)
		}
	}
	if len(changed) == 0 && !initializing {
		return 0
	}
	slices.Sort(uids)
	if err := writeUsers(uids); err != nil {
		term.UIErr(stderr, fmt.Sprintf("Cannot write %s: %v", usersFile, err))
		return 1
	}
	if len(changed) == 0 {
		return 0
	}
	if verb == "add" {
		term.UIOK(stdout, "Allowed to run scuro: %s", strings.Join(changed, ", "))
	} else {
		term.UIOK(stdout, "No longer allowed to run scuro: %s", strings.Join(changed, ", "))
		term.UINote(stdout, "Their VMs keep running, and their vaults and disks stay. Root can stop the VMs")
	}
	return 0
}
