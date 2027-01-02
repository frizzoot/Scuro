package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

var createUsage = SynopsisOf("create")

// template is the policy a new VM is made from: a policy name from the policy
// directories, or a policy file.
type template struct {
	path  string // the file the policy was read from
	text  []byte
	p     *policy.Policy
	image string // the image to boot: -image, or the template's own
}

// isPolicyFile reports whether a template argument names a file rather than
// a policy in the policy directories.
func isPolicyFile(s string) bool {
	return strings.ContainsRune(s, '/') || strings.HasSuffix(s, ".json")
}

// loadTemplate reads a template. The image is image when given, otherwise
// the template's image.name, otherwise the installed image with the
// template's name. A policy file without image.name needs image. A saved VM
// never decides the image of a new one.
func loadTemplate(from, image string) (template, error) {
	t := template{path: from}
	if !isPolicyFile(from) {
		path, err := app.FindPolicy(from, app.PolicyDirs())
		if err != nil {
			return t, err
		}
		t.path = path
	}
	p, text, err := policy.Read(t.path)
	if err != nil {
		return t, err
	}
	t.p, t.text, t.image = p, text, image
	switch {
	case t.image != "":
	case p.Image.Name != "":
		t.image = p.Image.Name
	case isPolicyFile(from):
		return t, errNeedImage
	default:
		t.image = from
	}
	return t, nil
}

// errNeedImage refuses a policy file that names no image (image.name), given
// without -image.
var errNeedImage = errors.New("the policy file does not name an image (image.name)")

// renamed is the template's policy under a new VM name, naming the image
// the VM boots (see policy.ForNewVM).
func (t template) renamed(name string) ([]byte, *policy.Policy, error) {
	if !policy.ValidName(name) {
		return nil, nil, fmt.Errorf("%q is not a valid VM name: 1-63 characters of a-z, 0-9 and '-', starting with a letter", name)
	}
	text, err := policy.ForNewVM(t.text, name, t.image)
	if err != nil {
		return nil, nil, err
	}
	p, err := policy.Parse(text)
	return text, p, err
}

// createCmd saves a new VM from a template, with a label and a hostname of
// its own. It checks the start first (image, kernel and capacity), and with
// -dry-run it saves nothing. Every VM it makes is new: it never replaces a
// saved definition. Three advanced options need -start: -forget-on-stop
// keeps no definition after the VM stops, and -reuse-vault or -reuse-disk
// attach the storage a removed VM of the same hostname left behind.
func createCmd(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("create", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, createUsage+notesOf("create")); WriteFlags(stderr, fs) }
	from := fs.String("from", "debian", "the policy to copy: a name from the policy directories, or a file")
	image := fs.String("image", "", "installed image (default: the policy's image.name, or the image named like the policy)")
	dryRun := fs.Bool("dry-run", false, "show the new VM's policy and start plan, and save nothing")
	start := fs.Bool("start", false, "start the new VM immediately")
	connect := fs.Bool("connect", false, "start the new VM, wait for SSH and log in. Needs a terminal")
	asJSON := fs.Bool("json", false, "write the result as JSON")
	project := fs.String("project", "", "add the new VM to this project, by name or path")
	hostname := fs.String("hostname", "", "the new VM's hostname (default: made from the label)")
	forget := fs.Bool("forget-on-stop", false, "with -start: delete the definition when the VM stops. A vault or imported disk stays")
	reuseVault := fs.Bool("reuse-vault", false, "with -start and -hostname: use the vault of a removed VM that had this hostname")
	reuseDisk := fs.Bool("reuse-disk", false, "with -start and -hostname: use the imported disk of a removed VM that had this hostname")
	operands, err := parseAnywhere(fs, args)
	if err != nil {
		return 2
	}
	if len(operands) != 1 || *from == "" {
		fmt.Fprint(stderr, createUsage)
		return 2
	}
	opts := startOptions{forget: *forget, reuseVault: *reuseVault, reuseDisk: *reuseDisk}
	if msg, hint := connectCheck(*connect, *asJSON, opts); msg != "" {
		term.UIErr(stderr, msg, hint)
		return 2
	}
	// A request to connect is a request to start: the VM starts once.
	*start = *start || *connect
	if msg, hint := opts.check(*start, *hostname, *project); msg != "" {
		term.UIErr(stderr, msg, hint)
		return 2
	}
	label := operands[0]
	t, err := loadTemplate(*from, *image)
	if err != nil {
		hint := "Pass a policy file instead: scuro create -from FILE -image IMAGE NAME"
		if errors.Is(err, errNeedImage) {
			hint = "Add -image IMAGE"
		} else if isPolicyFile(*from) {
			hint = "Check the file: scuro policy check " + *from
		}
		term.UIErr(stderr, term.ErrText(err), hint)
		return 1
	}
	// A dry run and the save use this one hostname: a name taken in
	// between is refused, never replaced by another.
	name, err := app.NewHostname(app.DaemonCall, label, *hostname)
	if err != nil {
		msg, hint := errHint(err)
		term.UIErr(stderr, msg, hint)
		return 1
	}
	text, p, err := t.renamed(name)
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	keys := app.LoginKeys()
	noKey := len(keys) == 0 && hostLogin(p) && imageNeedsLogin(t.image)
	switch {
	case noKey && *reuseVault:
		// An installed system keeps the keys it got at its first start.
		noKey = false
		term.UIWarn(stderr, "No SSH key was found in ~/.ssh. SSH works only with a key that the existing vault already accepts")
	case noKey && !*dryRun:
		term.UIErr(stderr, "The "+t.image+" image takes an SSH key for login, and there is none in ~/.ssh",
			"Make one, then run the same command again: ssh-keygen -t ed25519")
		return 1
	}
	sshPort := 0
	if *connect {
		var problems [][2]string
		if sshPort, problems = connectNeeds(p, *dryRun, stderr); len(problems) != 0 {
			for _, pr := range problems {
				if *dryRun {
					term.UIWarn(stderr, "%s", pr[0])
				} else {
					term.UIErr(stderr, pr[0], pr[1])
				}
			}
			if !*dryRun {
				term.UINote(stderr, "Nothing was saved")
				return 1
			}
		}
	}
	if *project != "" {
		if err := checkJoin(*project, name); err != nil {
			msg, hint := errHint(err)
			term.UIErr(stderr, msg, hint)
			return 1
		}
	}
	plan, ok := createPlan(opts.planRequest(string(text), t.image), stderr)
	if !ok {
		return 1
	}
	result := map[string]any{"action": "create", "name": name, "label": label, "policy_file": t.path, "image": t.image}
	opts.describe(result, *start)
	if *dryRun {
		return createDryRun(label, name, t, p, plan, noKey, *start, sshPort, opts, result, *asJSON, stdout, stderr)
	}
	short := plan.Capacity.Problems
	if *start && !opts.reuseVault {
		// A new vault installs the system on its first start.
		warnMissingSources(stderr, t.image, p)
	}
	if *start && len(short) != 0 {
		for _, problem := range short {
			term.UIErr(stderr, problem)
		}
		term.UINote(stderr, "Nothing was saved")
		return 1
	}
	// An advanced start saves and starts in one step, so storage is
	// attached, or the definition forgotten, only by a start that works.
	var started *helperipc.Response
	var definition string
	save := func() bool {
		if opts.advanced() {
			req := opts.startRequest(string(text), t.image, label, keys)
			resp, ok := lifecycleCall(req, stderr)
			started = resp
			return ok
		}
		resp, ok := lifecycleCall(helperipc.Request{Op: helperipc.OpCreate, Policy: string(text), Image: t.image, Label: label, LoginKeys: keys}, stderr)
		definition = app.SavedDefinition(resp, name)
		return ok
	}
	saved := func() {
		for _, problem := range short {
			term.UIWarn(stderr, "%s", problem)
		}
		for _, secret := range missingSecrets(app.DaemonCall, p) {
			term.UIWarn(stderr, "The secret %s is not set. %s cannot start without it", secret, name)
		}
		if *asJSON {
			return
		}
		term.UIOK(stdout, "Created %s", term.Quote(label))
		rows := append([][2]string{{"Hostname", name}, {"Policy", t.path}, {"Image", t.image}}, opts.rows()...)
		if !*start {
			rows = append(rows, [2]string{"State", "Stopped"})
			if p.Network.FullInternet() { // a start says it in its summary
				rows = append(rows, [2]string{"Internet", policy.FullInternetNote})
			}
		}
		term.UIRows(stdout, rows...)
	}
	// An advanced save is also the start.
	done := []string{stepSave}
	if opts.advanced() {
		done = append(done, stepStart)
	}
	if *project == "" {
		if !save() {
			return 1
		}
		saved()
	} else {
		change, how := saveInProject(app.DaemonCall, *project, name, save, saved, stderr)
		switch how {
		case notSaved:
			return 1
		case savedOnly:
			return partialResult(stdout, stderr, *asJSON, result, app.OutcomePartial, done, stepJoin, *project)
		}
		done = append(done, stepJoin)
		if *asJSON {
			r := app.ReadProject(change.Path, app.DaemonCall)
			result["project"], result["project_check"] = change.Project, r.Status
			warnCheck(stderr, r)
		} else {
			writeJoined(app.DaemonCall, stdout, stderr, change)
		}
	}
	if definition != "" {
		result["definition"] = definition
	}
	if !*start {
		if *asJSON {
			return writeJSONObject(stdout, stderr, result)
		}
		return 0
	}
	resp := started
	if resp == nil {
		var outcome string
		if resp, outcome = bootSaved(name, definition, stderr); resp == nil {
			return partialResult(stdout, stderr, *asJSON, result, outcome, done, stepStart, *project)
		}
	}
	if *asJSON {
		if len(resp.VMs) != 1 || resp.VMs[0].Name != name || resp.VMs[0].Instance == "" {
			term.UIErr(stderr, "Cannot confirm which VM was started. Check it with scuro ps before you remove anything")
			return 1
		}
		// The row describes the VM the daemon started: its label and image
		// come from it, not from the request.
		vm := resp.VMs[0]
		result["vm"], result["definition"] = vm, vm.Definition
		if vm.Image != "" {
			result["image"] = vm.Image
		}
		if vm.Label != "" {
			result["label"] = vm.Label
		}
		return writeJSONObject(stdout, stderr, result)
	}
	writeStarted(stdout, resp.VMs, "started")
	if !*connect {
		return 0
	}
	return connectNew(name, resp, stderr)
}

// connectCheck says why -connect does not go with the other options, or ""
// when it does. It is checked before anything is read or saved.
func connectCheck(connect, asJSON bool, opts startOptions) (msg, hint string) {
	switch {
	case !connect:
		return "", ""
	case asJSON:
		return "-connect starts a terminal session and cannot write JSON", "For a script, run scuro create -start -json, then scuro ssh"
	case opts.advanced():
		return "-connect cannot be used with -forget-on-stop, -reuse-vault or -reuse-disk", "Run scuro create -start with those options, then scuro ssh"
	}
	return "", ""
}

// connectTerminal reports whether a session can use this terminal. Tests
// replace it.
var connectTerminal = func(stderr io.Writer) bool {
	return term.IsTTY(stderr) && term.IsTTY(os.Stdin) && term.IsTTY(os.Stdout)
}

// connectNeeds checks what a login to the new VM takes before anything is
// saved: a port that its policy lets this host reach, the ssh client and,
// unless it is a dry run, a terminal. It returns the port and each problem
// with its hint.
func connectNeeds(p *policy.Policy, dryRun bool, stderr io.Writer) (int, [][2]string) {
	var problems [][2]string
	port, err := pickSSHPort(app.HostPorts(p))
	if err != nil {
		port = 0
		problems = append(problems, [2]string{"Cannot connect to the new VM. " + term.ErrText(err), "Run scuro create -start without -connect"})
	}
	if _, err := findSSH(); err != nil {
		problems = append(problems, [2]string{"ssh is not installed", "Install the OpenSSH client package"})
	}
	if !dryRun && !connectTerminal(stderr) {
		problems = append(problems, [2]string{"-connect needs an interactive terminal", "In a script, run scuro create -start, then scuro ssh"})
	}
	return port, problems
}

// connectNew logs in to the VM that create started, by the hostname and
// boot the daemon reported, never by its label. A failed connection leaves
// the VM running: the create worked.
func connectNew(name string, resp *helperipc.Response, stderr io.Writer) int {
	if len(resp.VMs) != 1 || resp.VMs[0].Name != name || resp.VMs[0].Instance == "" {
		term.UIErr(stderr, "Cannot connect to "+name+". The started VM could not be identified", "Run scuro ps to check its state")
		return 1
	}
	started := resp.VMs[0]
	vms, ok := listVMs(stderr)
	if !ok {
		return 1
	}
	v, found := app.VMOfName(vms, name)
	if !found || v.Instance != started.Instance {
		term.UIErr(stderr, replacedText(name), "Run scuro ps to check its state")
		return 1
	}
	self, err := osExecutable()
	if err != nil {
		term.UIErr(stderr, term.ErrText(err))
		return 1
	}
	// The terminal was checked before the save, so ssh runs as a child and
	// this command can say how the session ended.
	rc, ran := sshSession(self, sshArgs{name: name, child: true}, v, stderr)
	if !ran || rc == 255 {
		connectAfter(name, v.Instance, ran, stderr)
	}
	if !ran {
		return 1
	}
	return rc
}

// connectAfter says what to do after a login to boot instance of name did
// not work. It reads the VM again first, so it never offers a retry to a
// boot that stopped or was replaced; what the wait said stays as it was.
func connectAfter(name, instance string, ran bool, stderr io.Writer) {
	vms, ok := listVMs(io.Discard)
	if !ok {
		term.UINote(stderr, "The state of the VM %s is unknown. Run scuro ps to check it", name)
		return
	}
	v, found := app.VMOfName(vms, name)
	switch {
	case !found || app.State(v) == helperipc.StateStopped:
		term.UINote(stderr, "The VM %s stopped. Run scuro logs %s to check the console", name, name)
	case v.Instance != instance:
		term.UINote(stderr, "The VM %s restarted or was replaced. Select the VM again with scuro ps", name)
	case ran:
		term.UINote(stderr, "SSH ended with status 255. The VM %s keeps running. To connect again, run scuro ssh -instance %s @%s", name, instance, name)
	default:
		term.UINote(stderr, "The VM %s keeps running. To connect, run scuro ssh -instance %s @%s", name, instance, name)
	}
}

// createPlan asks for the start plan of a new VM: the image, the kernel and
// whether the host has room. It fails when the start could never work, such
// as for an image that is not installed, a name that is in use, or kept
// storage that is not there.
func createPlan(req helperipc.Request, stderr io.Writer) (*helperipc.StartPlan, bool) {
	resp, ok := lifecycleCall(req, stderr)
	if !ok {
		return nil, false
	}
	if resp.StartPlan == nil {
		term.UIErr(stderr, "The daemon did not return a start plan")
		return nil, false
	}
	return resp.StartPlan, true
}

// createDryRun shows what create would do and does none of it. Without
// -start, a host that is short of room now is a warning, as it is for the
// save itself; with -start, it is the error the start would end in.
func createDryRun(label, name string, t template, p *policy.Policy, plan *helperipc.StartPlan, noKey, start bool, sshPort int, opts startOptions, result map[string]any, asJSON bool, stdout, stderr io.Writer) int {
	if noKey {
		term.UIWarn(stderr, "The %s image takes an SSH key for login, and there is none in ~/.ssh", t.image)
	}
	if asJSON {
		result["dry_run"], result["policy"], result["plan"] = true, p, plan
		if rc := writeJSONObject(stdout, stderr, result); rc != 0 {
			return rc
		}
	} else {
		io.WriteString(stdout, ShowPolicy(p))
		fmt.Fprintf(stdout, "Start plan for %s\n", app.LabelAndHost(label, name))
		rows := [][2]string{{"Label", term.Clean(label)}, {"Hostname", name}, {"Policy", t.path}}
		if start {
			rows = append(rows, [2]string{"Start", "At once"})
		}
		if sshPort != 0 {
			rows = append(rows, [2]string{"Connect", fmt.Sprintf("SSH on port %d", sshPort)})
		}
		rows = append(rows, opts.rows()...)
		term.UIRows(stdout, append(rows, app.StartPlanRows(plan)...)...)
		for _, secret := range missingSecrets(app.DaemonCall, p) {
			term.UIWarn(stderr, "The secret %s is not set. %s cannot start without it", secret, name)
		}
	}
	return capacityResult(plan, start, stderr)
}

// capacityResult prints what the host lacks for a start: an error when the VM
// would start at once, else a warning.
func capacityResult(plan *helperipc.StartPlan, start bool, stderr io.Writer) int {
	for _, problem := range plan.Capacity.Problems {
		if start {
			term.UIErr(stderr, problem)
		} else {
			term.UIWarn(stderr, "%s", problem)
		}
	}
	if start && len(plan.Capacity.Problems) != 0 {
		return 1
	}
	return 0
}

// startOptions are create's advanced start options.
type startOptions struct {
	forget, reuseVault, reuseDisk bool
}

// advanced reports whether create saves and starts in one start.
func (o startOptions) advanced() bool { return o.forget || o.reuseVault || o.reuseDisk }

// check says why the options do not go together, or "" when they do.
func (o startOptions) check(start bool, hostname, project string) (msg, hint string) {
	reuse := o.reuseVault || o.reuseDisk
	switch {
	case o.reuseVault && o.reuseDisk:
		return "Reuse either a vault or an imported disk, not both", ""
	case reuse && o.forget:
		return "Kept storage is attached only to a VM that stays saved", "Leave out -forget-on-stop"
	case reuse && (!start || hostname == ""):
		return "Attaching kept storage needs -start and the hostname of the removed VM", "Add -start -hostname HOSTNAME"
	case o.forget && !start:
		return "Only a VM that starts now can be forgotten when it stops", "Add -start"
	case o.forget && project != "":
		return "A VM that is forgotten when it stops cannot join a project", "Leave out -forget-on-stop, or -project"
	}
	return "", ""
}

// reuse names the kept storage the new VM attaches, or "".
func (o startOptions) reuse() string {
	switch {
	case o.reuseVault:
		return helperipc.ReattachVault
	case o.reuseDisk:
		return helperipc.ReattachDisk
	}
	return ""
}

// planRequest asks for the start plan of exactly this start.
func (o startOptions) planRequest(text, image string) helperipc.Request {
	return helperipc.Request{Op: helperipc.OpStartPlan, Policy: text, Image: image, Forget: o.forget, ReuseVault: o.reuseVault, ReuseDisk: o.reuseDisk}
}

// startRequest is the one start that saves and starts an advanced VM.
func (o startOptions) startRequest(text, image, label string, keys []string) helperipc.Request {
	req := ChangeRun("", text, image, keys).Req
	req.Label, req.Forget, req.ReuseVault, req.ReuseDisk = label, o.forget, o.reuseVault, o.reuseDisk
	return req
}

// describe adds the options to a JSON result.
func (o startOptions) describe(result map[string]any, start bool) {
	if start {
		result["start"] = true
	}
	if o.forget {
		result["forget_on_stop"] = true
	}
	if r := o.reuse(); r != "" {
		result["reuse"] = r
	}
}

// rows are the fact rows that show the options.
func (o startOptions) rows() [][2]string {
	var rows [][2]string
	if o.forget {
		rows = append(rows, [2]string{"After Stop", "Definition removed. A vault or disk stays"})
	}
	switch o.reuse() {
	case helperipc.ReattachVault:
		rows = append(rows, [2]string{"Vault", "Kept vault attached"})
	case helperipc.ReattachDisk:
		rows = append(rows, [2]string{"Disk", "Kept disk attached"})
	}
	return rows
}

// checkJoin reports why a new VM could not join a project, before the VM
// is saved.
func checkJoin(ref, name string) error {
	e, err := app.OpenProjectEdit(ref)
	if err != nil {
		return err
	}
	defer e.Close()
	return e.CanAdd(name)
}

// missingSecrets names the secrets that p uses and that are not set. When
// the secrets cannot be listed, it names none: the start checks them again.
func missingSecrets(be app.Backend, p *policy.Policy) []string {
	if len(p.Network.Secrets) == 0 {
		return nil
	}
	resp, err := be(helperipc.Request{Op: helperipc.OpSecretListTyped})
	if err != nil || resp.Error != "" || resp.SecretsLocked {
		return nil
	}
	set := map[string]bool{}
	for _, s := range resp.TypedSecrets {
		set[s.Name] = true
	}
	var out []string
	for _, r := range p.Network.Secrets {
		if !set[r.Name] && !slices.Contains(out, r.Name) {
			out = append(out, r.Name)
		}
	}
	return out
}
