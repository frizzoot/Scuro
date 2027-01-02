package app

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"scuro/internal/policy"
	"scuro/internal/term"
)

// The result of a project check, and of each rule in it.
const (
	AccessPass       = "Pass"
	AccessFail       = "Fail"
	accessIncomplete = "Incomplete"
	AccessInvalid    = "Invalid"
)

// What a check found, besides the route statuses Agreed, Blocked, Remote
// and Unknown.
const (
	FoundOutside = "Outside" // the other end is not a member: only the member's policy is read
	FoundNone    = "None"    // the policies do not open the recorded route
	FoundOn      = "On"
	foundOff     = "Off"
)

// Stable values of accessCheck.Check, for scripts.
const (
	CheckRoute    = "route"
	CheckHostExec = "host_exec"
)

// AccessCheck is one rule of a project check: a route, or the host
// commands of one member.
type AccessCheck struct {
	Check  string `json:"check"`
	From   string `json:"from"`
	To     string `json:"to"`
	Port   int    `json:"port,omitempty"`
	Listed bool   `json:"listed"`
	Found  string `json:"found"`
	Result string `json:"result"`
	Note   string `json:"note,omitempty"` // why a route does not work
}

// MemberState is a member and whether its policy could be read.
type MemberState struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"` // "vm" or "file"
	File    string `json:"file,omitempty"`
	Problem string `json:"problem,omitempty"`
}

// KindLabel is the Title Case name of a member's kind, for tables.
func (m MemberState) KindLabel() string {
	if m.Kind == "file" {
		return "File"
	}
	return "VM"
}

// PolicyLabel says where the member's policy comes from, or why it cannot
// be read.
func (m MemberState) PolicyLabel() string {
	switch {
	case m.Problem != "":
		return term.Sentence(m.Problem)
	case m.Kind == "file":
		return m.File
	}
	return "Saved VM"
}

type ProjectResult struct {
	Name    string        `json:"name"`
	Path    string        `json:"path"`
	Status  string        `json:"status"`
	Members []MemberState `json:"members"`
	Routes  int           `json:"routes"` // routes in the record
	Checks  []AccessCheck `json:"checks"`
	// Reason says why the status is Incomplete: ReasonNoMembers,
	// ReasonUnreadable or ReasonChanging. A project file that cannot be
	// read is a Problem.
	Reason  string `json:"reason,omitempty"`
	Problem string `json:"problem,omitempty"`
}

// The reasons for an Incomplete check.
const (
	ReasonNoMembers  = "no_members"
	ReasonUnreadable = "policy_unreadable"
	// ReasonChanging: the members' policies changed while they were read,
	// on every try, so no check was made from one state.
	ReasonChanging = "policies_changing"
)

// IsMember reports whether name is a member of the project.
func (r ProjectResult) IsMember(name string) bool {
	return slices.ContainsFunc(r.Members, func(m MemberState) bool { return m.Name == name })
}

// IsVMMember reports whether name is a VM member of the project.
func (r ProjectResult) IsVMMember(name string) bool {
	return slices.ContainsFunc(r.Members, func(m MemberState) bool { return m.Name == name && m.Kind == "vm" })
}

// ReadProject reads and checks the project at path: its directory or its file.
// The VM members' policies come from be. A nil be reads no VM policy.
func ReadProject(path string, be Backend) ProjectResult {
	return ReadProjectAt(ProjectPath(path), NewVMPolicies(be))
}

func ReadProjectAt(path string, vms *vmPolicies) ProjectResult {
	// The members' policies are read one VM at a time. A check is made
	// only from reads of one state: a change between two reads reads them
	// again, and a state that keeps changing is Incomplete.
	var r ProjectResult
	for range projectReadTries {
		vms.begin()
		r = readProjectOnce(path, vms)
		names := vms.end()
		if vms.consistent(names) {
			return r
		}
		vms.forget(names)
	}
	if r.Status != AccessInvalid {
		// The findings of the last try mix two policy states: none of
		// them is reported, in text or JSON.
		r.Status, r.Reason, r.Checks = accessIncomplete, ReasonChanging, []AccessCheck{}
		for i := range r.Members {
			r.Members[i].Problem = ""
		}
	}
	return r
}

// errPoliciesChanging: the members' policies changed while they were
// read, on every try, so they were never read from one state.
var errPoliciesChanging = errors.New("VM permissions changed during the review")

// readMembersConsistent is readMembers from one policy state: reads of
// two states are read again, and a state that keeps changing is
// errPoliciesChanging. A change to a project uses it, so that it never
// records a combination of policies that was never in force.
func readMembersConsistent(root *os.Root, p *policy.Project, vms *vmPolicies) (memberRead, error) {
	for range projectReadTries {
		vms.begin()
		read := readMembers(root, p, vms)
		names := vms.end()
		if vms.consistent(names) {
			return read, nil
		}
		vms.forget(names)
	}
	return memberRead{}, errPoliciesChanging
}

// projectReadTries bounds the reads of a project whose VMs keep changing.
const projectReadTries = 3

func readProjectOnce(path string, vms *vmPolicies) ProjectResult {
	r := ProjectResult{Name: ProjectName(path), Path: path, Status: AccessInvalid, Members: []MemberState{}, Checks: []AccessCheck{}}
	root, p, err := OpenProjectFile(path)
	if err != nil {
		r.Problem = term.ErrText(err)
		return r
	}
	defer root.Close()
	r.Routes = len(p.Routes)
	read := readMembers(root, p, vms)
	r.Members = read.states
	r.Checks = evaluate(p, read.ends, read.unread)
	if r.Checks == nil {
		r.Checks = []AccessCheck{} // scripts can always iterate it
	}
	r.Status = resultOf(r.Checks, len(read.unread) > 0)
	switch {
	case len(p.Members) == 0:
		r.Status, r.Reason = accessIncomplete, ReasonNoMembers
	case r.Status == accessIncomplete:
		r.Reason = ReasonUnreadable
	}
	return r
}

// ProjectPath is the absolute path of a project's file, given its directory or
// its file.
func ProjectPath(path string) string {
	if info, err := os.Lstat(path); err == nil && info.IsDir() {
		path = filepath.Join(path, ProjectFile)
	}
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	return path
}

// readProjectIndex reads only the members, for lists and choices.
func readProjectIndex(path string) (ProjectResult, error) {
	r := ProjectResult{Name: ProjectName(path), Path: path, Members: []MemberState{}, Checks: []AccessCheck{}}
	root, p, err := OpenProjectFile(path)
	if err != nil {
		return r, err
	}
	root.Close()
	r.Routes = len(p.Routes)
	for _, m := range p.Members {
		r.Members = append(r.Members, memberState(m, ""))
	}
	return r, nil
}

func OpenProjectFile(path string) (*os.Root, *policy.Project, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, missingProject(path)
	} else if err != nil {
		return nil, nil, err
	}
	data, err := projectRead(root, filepath.Base(path))
	if err == nil {
		var p *policy.Project
		if p, err = policy.ParseProject(data); err == nil {
			return root, p, nil
		}
		err = fmt.Errorf("%s: %w", HomeShort(path), err)
	} else if errors.Is(err, os.ErrNotExist) {
		err = missingProject(path)
	}
	root.Close()
	return nil, nil, err
}

// missingProject says what is missing when the project file path cannot
// be found: the path that was given, or the project file of a directory that
// exists. A project named by a path that is not there is not reported as
// a problem of the directory above it.
func missingProject(path string) error {
	dir := filepath.Dir(path)
	if filepath.Base(path) != ProjectFile {
		dir = path
	} else if info, err := os.Stat(dir); err == nil && info.IsDir() {
		return errors.New("no scuro.json in " + HomeShort(dir))
	}
	return errors.New(HomeShort(dir) + " does not exist")
}

// ProjectName is the name of the directory that holds the project file.
func ProjectName(path string) string {
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	return filepath.Base(filepath.Dir(path))
}

func memberState(m policy.ProjectMember, problem string) MemberState {
	if m.File != "" {
		return MemberState{Name: m.Name, Kind: "file", File: m.File, Problem: problem}
	}
	return MemberState{Name: m.Name, Kind: "vm", Problem: problem}
}

// memberRead is what reading the members' policies found.
type memberRead struct {
	ends   []PolicyEnd
	unread map[string]bool // members whose policy cannot be read
	states []MemberState
}

// readMembers reads each member's policy: a VM member's from Scuro, a file
// member's from the project directory.
func readMembers(root *os.Root, p *policy.Project, vms *vmPolicies) memberRead {
	out := memberRead{unread: map[string]bool{}, states: []MemberState{}}
	for _, m := range p.Members {
		end, err := readMember(root, m, vms)
		problem := ""
		if err != nil {
			problem = term.ErrText(err)
			out.unread[m.Name] = true
		} else {
			out.ends = append(out.ends, end)
		}
		out.states = append(out.states, memberState(m, problem))
	}
	return out
}

func readMember(root *os.Root, m policy.ProjectMember, vms *vmPolicies) (PolicyEnd, error) {
	end, _, _, err := loadMember(root, m, vms)
	return end, err
}

// loadMember reads a member's policy: a VM member's from Scuro, a file
// member's from the project directory. The policy must be valid and name the
// member. It returns the policy, its text and, for a VM, the saved policy a
// change starts from. A project check and a change read it the same way.
func loadMember(root *os.Root, m policy.ProjectMember, vms *vmPolicies) (PolicyEnd, []byte, string, error) {
	if m.File == "" {
		v, err := vms.get(m.Name)
		if err != nil {
			return PolicyEnd{}, nil, "", err
		}
		pol, text, err := vmPolicyText(v, m.Name)
		return PolicyEnd{VM: m.Name, File: m.Name, Pol: pol}, text, v.Base, err
	}
	end, text, err := ProjectPolicy(root, m.File)
	switch {
	case errors.Is(err, os.ErrNotExist):
		err = errors.New(m.File + " is missing")
	case err == nil && end.VM != m.Name:
		err = fmt.Errorf("%s names %s, not %s", m.File, end.VM, m.Name)
	}
	return end, text, "", err
}

// projectRows are the routes that ends give, as a project check sees them:
// a route whose other end is not a member is Outside.
func projectRows(p *policy.Project, ends []PolicyEnd) []RouteCheck {
	members := map[string]bool{}
	for _, m := range p.Members {
		members[m.Name] = true
	}
	read := map[string]bool{}
	for _, e := range ends {
		read[e.VM] = true
	}
	rows := checkRoutes(ends, false)
	for i, row := range rows {
		if row.Status != CheckUnknown {
			continue
		}
		other := row.To
		if !read[row.From] {
			other = row.From
		}
		if !members[other] {
			rows[i].Status, rows[i].Note = FoundOutside, ""
		}
	}
	return rows
}

// evaluate compares the access that the readable members give with the
// record. A member in unread has a policy that cannot be read.
func evaluate(p *policy.Project, ends []PolicyEnd, unread map[string]bool) []AccessCheck {
	found := map[policy.ProjectRoute]RouteCheck{}
	var order []policy.ProjectRoute
	for _, row := range projectRows(p, ends) {
		k := policy.ProjectRoute{From: row.From, To: row.To, Port: row.Port}
		if _, ok := found[k]; !ok {
			order = append(order, k)
		}
		found[k] = row
	}
	var checks []AccessCheck
	listed := map[policy.ProjectRoute]bool{}
	for _, r := range p.Routes {
		listed[r] = true
		c := AccessCheck{Check: CheckRoute, From: r.From, To: r.To, Port: r.Port, Listed: true}
		row, ok := found[r]
		switch {
		case ok:
			c.Found, c.Note = row.Status, row.Note
		case unread[r.From] || unread[r.To]:
			c.Found = CheckUnknown
		default:
			c.Found = FoundNone
		}
		checks = append(checks, c)
	}
	for _, k := range order {
		if listed[k] {
			continue
		}
		row := found[k]
		checks = append(checks, AccessCheck{Check: CheckRoute, From: k.From, To: k.To, Port: k.Port, Found: row.Status, Note: row.Note})
	}
	for i := range checks {
		checks[i].Result = routeResult(checks[i])
	}
	slices.SortStableFunc(checks, func(a, b AccessCheck) int {
		return compareRoutes(policy.ProjectRoute{From: a.From, To: a.To, Port: a.Port}, policy.ProjectRoute{From: b.From, To: b.To, Port: b.Port})
	})
	on := map[string]bool{}
	for _, e := range ends {
		on[e.VM] = e.Pol.Network.HostExec
	}
	members := slices.Clone(p.Members)
	slices.SortFunc(members, func(a, b policy.ProjectMember) int { return strings.Compare(a.Name, b.Name) })
	for _, m := range members {
		c := AccessCheck{Check: CheckHostExec, From: policy.PeerHost, To: m.Name, Listed: slices.Contains(p.HostExec, m.Name)}
		switch {
		case unread[m.Name]:
			c.Found, c.Result = CheckUnknown, accessIncomplete
		case on[m.Name]:
			c.Found = FoundOn
		default:
			c.Found = foundOff
		}
		if c.Result == "" {
			c.Result = AccessFail
			if c.Listed == (c.Found == FoundOn) {
				c.Result = AccessPass
			}
		}
		checks = append(checks, c)
	}
	return checks
}

func routeResult(c AccessCheck) string {
	switch c.Found {
	case CheckUnknown:
		return accessIncomplete
	case CheckAgreed, FoundOutside, StatusRemote:
		if c.Listed {
			return AccessPass
		}
	}
	return AccessFail
}

// resultOf is Fail when any rule failed, even if others cannot be checked.
func resultOf(checks []AccessCheck, unread bool) string {
	result := AccessPass
	if unread {
		result = accessIncomplete
	}
	for _, c := range checks {
		switch c.Result {
		case AccessFail:
			return AccessFail
		case accessIncomplete:
			result = accessIncomplete
		}
	}
	return result
}

// ExitCode is 0 for Pass, 1 for Fail and 2 for Incomplete or Invalid.
func (r ProjectResult) ExitCode() int {
	switch r.Status {
	case AccessPass:
		return 0
	case AccessFail:
		return 1
	}
	return 2
}

// CheckLabel is the Title Case name of a rule, for tables.
func (c AccessCheck) CheckLabel() string {
	if c.Check == CheckHostExec {
		return "Host Exec"
	}
	return "Route"
}

// What is the rule in words: "web to api on port 8080" or "Host commands
// in api".
func (c AccessCheck) What() string {
	if c.Check == CheckHostExec {
		return "Host commands in " + c.To
	}
	return fmt.Sprintf("%s to %s on port %d", c.From, c.To, c.Port)
}

// IsHostExec reports whether the rule is about a member's host commands.
func (c AccessCheck) IsHostExec() bool { return c.Check == CheckHostExec }

// Detail says in a few words why a route has its result, or "" when nothing
// needs saying.
func (c AccessCheck) Detail() string {
	switch {
	case c.Check == CheckHostExec:
		return ""
	case c.Found == StatusBlocked:
		return c.Note
	case c.Found == FoundNone:
		return "The policies do not open it"
	case c.Found == CheckUnknown:
		return "A policy cannot be read"
	case !c.Listed:
		return "Not listed in the project"
	case c.Found == FoundOutside:
		return "The other end is not a member"
	case c.Found == StatusRemote:
		return "The other end is on a paired host"
	}
	return ""
}

// ListedLabel is Yes or No.
func (c AccessCheck) ListedLabel() string {
	if c.Listed {
		return "Yes"
	}
	return "No"
}

// WriteChecks prints every rule as a table row.
func (r ProjectResult) WriteChecks(w io.Writer) {
	if len(r.Checks) == 0 {
		return
	}
	t := term.NewTable("CHECK", "FROM", "TO", "PORT", "LISTED", "FOUND", "RESULT")
	for _, c := range r.Checks {
		port := "-"
		if c.Port > 0 {
			port = strconv.Itoa(c.Port)
		}
		t.AddStyled([]string{c.CheckLabel(), term.Clean(c.From), term.Clean(c.To), port, c.ListedLabel(), c.Found, c.Result},
			[]string{"", "", "", "", "", "", ResultStyle(c.Result)})
	}
	t.Print(w)
	fmt.Fprintln(w)
}

// ResultStyle is the colour of a check result.
func ResultStyle(result string) string {
	switch result {
	case AccessPass:
		return term.AnsiGreen
	case accessIncomplete:
		return term.AnsiYellow
	}
	return term.AnsiRed
}

// WriteSummary prints the result line and the notes that explain it.
func (r ProjectResult) WriteSummary(stdout, stderr io.Writer) {
	name := term.Clean(r.Name)
	failed := 0
	for _, c := range r.Checks {
		if c.Result == AccessFail {
			failed++
		}
	}
	switch r.Status {
	case AccessPass:
		term.UIOK(stdout, "Checked %s in %s", CountWord(len(r.Checks), "rule", "rules"), name)
		return
	case AccessFail:
		term.UIErr(stderr, fmt.Sprintf("%d of %s failed in %s", failed, CountWord(len(r.Checks), "rule", "rules"), name))
	default:
		term.UIWarn(stderr, "Cannot check all rules in %s", name)
	}
	for _, n := range r.Notes() {
		term.UINote(stderr, "%s", n)
	}
	if r.Reason == ReasonNoMembers {
		ref := projectRefArg(r.Path)
		fmt.Fprintf(stderr, "    %s Add a saved VM with scuro project add %s VM, or a new VM with scuro create -project %s LABEL\n",
			term.Paint(stderr, term.AnsiDim, "Hint:"), ref, ref)
	}
	if r.Status == AccessFail && r.CanAccept() {
		// The hint previews: accept itself changes the project file.
		fmt.Fprintf(stderr, "    %s %s\n", term.Paint(stderr, term.AnsiDim, "Hint:"), strings.TrimSpace("Preview the update to the project: scuro project accept -dry-run "+projectRef(r)))
	}
}

// Summary says the result in a few words: "Checked 6 rules", "1 of 6 rules
// failed".
func (r ProjectResult) Summary() string {
	switch {
	case r.Problem != "":
		return term.Sentence(term.Clean(r.Problem))
	case len(r.Members) == 0:
		return "No members"
	case r.Status == AccessPass:
		return "Checked " + CountWord(len(r.Checks), "rule", "rules")
	case r.Status == AccessFail:
		failed := 0
		for _, c := range r.Checks {
			if c.Result == AccessFail {
				failed++
			}
		}
		return fmt.Sprintf("%d of %s failed", failed, CountWord(len(r.Checks), "rule", "rules"))
	}
	return "Cannot check all rules"
}

// CanAccept reports a failure that project accept can fix: anything except
// a route that does not work. Accept needs every member's policy.
func (r ProjectResult) CanAccept() bool {
	for _, m := range r.Members {
		if m.Problem != "" {
			return false
		}
	}
	for _, c := range r.Checks {
		if c.Result == AccessFail && c.Found != StatusBlocked {
			return true
		}
	}
	return false
}

// projectRef is how a command line names the project: its name for a
// personal project, else the path of its directory.
func projectRef(r ProjectResult) string { return projectRefOf(r.Path) }

// projectRefOf is the project at path as one shell word, ready to paste
// into a command: "" for the project in the current directory, the name of a
// personal project, or the path of its directory: ./ and the path below the
// current directory, or the full path with ~ for the home directory, whichever
// is shorter. The word is quoted only when it needs to be.
func projectRefOf(path string) string {
	if base, err := PersonalProjects(); err == nil && filepath.Dir(filepath.Dir(path)) == base {
		return term.ShellWord(ProjectName(path))
	}
	dir := filepath.Dir(path)
	wd, err := os.Getwd()
	if err == nil && wd == dir {
		return ""
	}
	shown := term.Clean(HomeShort(dir))
	if err == nil {
		// A path below the current directory, when it is no longer.
		if rel, err := filepath.Rel(wd, dir); err == nil && rel != ".." && !strings.HasPrefix(rel, "../") && len(rel)+2 <= len(shown) {
			shown = "./" + term.Clean(rel)
		}
	}
	return term.ShellWord(shown)
}

// Notes explain each rule that failed or could not be checked.
func (r ProjectResult) Notes() []string {
	if r.Problem != "" {
		return []string{term.Sentence(term.Clean(r.Problem))}
	}
	if len(r.Members) == 0 {
		return []string{"The project has no members."}
	}
	var out []string
	if r.Reason == ReasonChanging {
		out = append(out, "VM policies changed during the check. The results may be inconsistent. Run scuro project check again after editing stops.")
	}
	for _, m := range r.Members {
		if m.Problem != "" {
			out = append(out, fmt.Sprintf("Cannot read the policy of %s: %s.", m.Name, term.Clean(m.Problem)))
		}
	}
	for _, c := range r.Checks {
		if c.Result != AccessFail {
			continue
		}
		route := fmt.Sprintf("the route from %s to %s on port %d", c.From, c.To, c.Port)
		switch {
		case c.Check == CheckHostExec && c.Listed:
			out = append(out, fmt.Sprintf("The project lists host commands for %s, but its policy turns them off.", c.To))
		case c.Check == CheckHostExec:
			out = append(out, fmt.Sprintf("Host commands are on for %s, and the project does not list them.", c.To))
		case c.Found == StatusBlocked:
			out = append(out, fmt.Sprintf("The route from %s to %s on port %d does not work: %s.", c.From, c.To, c.Port, term.Clean(c.Note)))
		case c.Listed:
			out = append(out, fmt.Sprintf("The project lists %s, but the policies do not open it.", route))
		default:
			out = append(out, fmt.Sprintf("The project does not list %s.", route))
		}
	}
	return out
}
