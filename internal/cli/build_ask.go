package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"scuro/internal/app"
	"scuro/internal/imagebuild"
	"scuro/internal/kernelstore"
	"scuro/internal/term"
)

// askEnv is what the questions look at to offer real choices.
type askEnv struct {
	root         string                    // Scuro source tree
	installedDir string                    // where built images are installed
	load         func(recipe string) error // fills in the spec from images/RECIPE
}

// savedSpec is the spec of images/RECIPE.
type savedSpec struct {
	*imagebuild.Spec
	recipe string
}

type option struct{ label, detail string }

// choose shows a numbered list plus, when custom is set, a free-text answer.
// The answer is an index into opts, or -1 with the typed text. check validates
// typed text; a bad answer is explained and asked again.
func (p *prompter) choose(opts []option, def int, custom string, check func(string) error) (int, string) {
	for i, o := range opts {
		d := ""
		if o.detail != "" {
			d = "  " + term.Paint(p.out, term.AnsiDim, o.detail)
		}
		fmt.Fprintf(p.out, "  %d) %s%s\n", i+1, o.label, d)
	}
	if custom != "" {
		fmt.Fprintf(p.out, "  or %s\n", custom)
	}
	defS := ""
	if def >= 0 && def < len(opts) {
		defS = fmt.Sprint(def + 1)
	}
	for {
		a := p.line("Your choice", defS)
		if n := atoiSmall(a); n >= 1 && n <= len(opts) {
			return n - 1, ""
		}
		if custom != "" && a != "" {
			if check == nil {
				return -1, a
			}
			if err := check(a); err != nil {
				term.UIWarn(p.out, "%v", err)
				continue
			}
			return -1, a
		}
		term.UIWarn(p.out, "Enter the number of one of the choices")
		if p.eof {
			return def, ""
		}
	}
}

func (p *prompter) heading(title, help string) {
	fmt.Fprintf(p.out, "\n%s\n", term.Paint(p.out, term.AnsiBold, title))
	if help != "" {
		fmt.Fprintf(p.out, "%s\n", term.Paint(p.out, term.AnsiDim, help))
	}
}

func describeSpec(root string, s *imagebuild.Spec) string {
	row := func(k, v string) string { return fmt.Sprintf("  %-12s %s\n", k, v) }
	none := func(v string) string {
		if v == "" {
			return "none"
		}
		return v
	}
	var b strings.Builder
	b.WriteString(row("name", s.Name))
	if p := s.Programs(); p != "" {
		b.WriteString(row("programs", app.ProgramsText(p)))
	}
	b.WriteString(row("kernel", s.Kernel))
	d, _ := imagebuild.LoadDefaults(root)
	if s.Snapshot != "" {
		d.Snapshot = s.Snapshot
	}
	if s.System == nil {
		b.WriteString(row("base", strings.TrimSpace("Debian "+imagebuild.Release(root, s))+", archive of "+none(d.Snapshot)))
		all := d.Packages
		for _, p := range s.Packages {
			if !slices.Contains(all, p) {
				all = append(all, p)
			}
		}
		b.WriteString(row("packages", none(strings.Join(all, " "))))
	} else {
		b.WriteString(row("first boot", strings.TrimSpace("Debian "+imagebuild.Release(root, s))+" into the vault"))
		b.WriteString(row("packages", none(strings.Join(s.System.Packages, " "))))
	}
	b.WriteString(row("components", none(strings.Join(s.Repos, " "))))
	gpu := "no"
	if s.NVIDIA != "" {
		gpu = "yes, NVIDIA " + s.NVIDIA
	}
	b.WriteString(row("GPU", gpu))
	b.WriteString(row("workload", none(s.Workload)))
	var cp []string
	for _, f := range s.Files {
		cp = append(cp, f.Src+" -> "+f.Dest)
	}
	for _, t := range s.Trees {
		cp = append(cp, t+"/ -> /")
	}
	b.WriteString(row("copied in", none(strings.Join(cp, ", "))))
	login := "no"
	if s.System != nil && slices.Contains(s.System.Packages, "openssh-server") {
		login = "host user's key at first start"
	} else if s.LoginHome != "" {
		login = "yes, home " + s.LoginHome
		// A file of the user's own can bring another server.
		if !slices.Contains(slices.Concat(d.Packages, s.Packages), "openssh-server") && len(s.Files)+len(s.Trees) == 0 {
			login = "no, the image has no SSH server"
		}
	}
	b.WriteString(row("ssh login", login))
	return strings.TrimRight(b.String(), "\n")
}

func listSpecs(root string) []savedSpec {
	paths, _ := filepath.Glob(filepath.Join(root, "images", "*", "spec.json"))
	sort.Strings(paths)
	var out []savedSpec
	for _, p := range paths {
		if s, err := imagebuild.LoadSpec(p); err == nil && s.Name != "" {
			out = append(out, savedSpec{s, filepath.Base(filepath.Dir(p))})
		}
	}
	return out
}

func installedImages(dir string) []string {
	ents, _ := os.ReadDir(dir)
	var out []string
	for _, e := range ents {
		if e.IsDir() {
			if _, err := os.Stat(filepath.Join(dir, e.Name(), "manifest.sig")); err == nil {
				out = append(out, e.Name())
			}
		}
	}
	return out
}

func basePackages(root string) []string {
	d, _ := imagebuild.LoadDefaults(root)
	return d.Packages
}

// workloadFiles finds workload JSON files in the source tree.
func workloadFiles(root string) []string {
	var out []string
	for _, pat := range []string{"images/*/workload*.json", "examples/workloads/*.json"} {
		m, _ := filepath.Glob(filepath.Join(root, pat))
		for _, f := range m {
			out = append(out, relTo(root, f))
		}
	}
	sort.Strings(out)
	return out
}

func kernelCandidates(_ string) []string {
	var out []string
	// An environment override is a deliberate custom selection.
	if p := os.Getenv("SCURO_KERNEL"); p != "" {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			out = append(out, p)
		}
	}
	store := kernelstore.New(app.KernelStoreDir, app.KernelKeysDir)
	for _, kind := range []string{"cpu", "gpu"} {
		if _, err := store.Current(kind); err == nil {
			out = append(out, kind)
		}
	}
	return out
}

func checkKernel(s string) error {
	if kernelstore.Kind(s) {
		_, err := kernelstore.New(app.KernelStoreDir, app.KernelKeysDir).Current(s)
		return err
	}
	return checkFile("kernel file")(s)
}

func checkFile(what string) func(string) error {
	return func(s string) error {
		p, err := imagebuild.ExpandPath(s, "")
		if err != nil {
			return err
		}
		if st, err := os.Stat(p); err != nil || !st.Mode().IsRegular() {
			return fmt.Errorf("%s: no such %s. Type the full path", s, what)
		}
		return nil
	}
}

// askSpec fills in a spec by asking. With review set (or after starting from a
// saved spec and choosing to change it) it asks every question, offering the
// current answer; otherwise only what is missing.
func askSpec(p *prompter, s *imagebuild.Spec, env askEnv, review bool) error {
	fmt.Fprintln(p.out, "Guest image setup. Press Enter to accept the answer shown in [brackets].")

	if s.Name == "" && s.Kernel == "" {
		saved := listSpecs(env.root)
		if len(saved) > 0 {
			p.heading("Start from", "A saved spec fills in all the answers. You can change them after that.")
			opts := []option{{"a new image", "answer every question"}}
			for _, sp := range saved {
				d := "no extra packages"
				if len(sp.Packages) > 0 {
					d = "packages: " + strings.Join(sp.Packages, " ")
				}
				if sp.NVIDIA != "" {
					d = "GPU " + sp.NVIDIA + "; " + d
				}
				opts = append(opts, option{"saved spec " + sp.Name, d})
			}
			idx, _ := p.choose(opts, 0, "", nil)
			if idx > 0 {
				if err := env.load(saved[idx-1].recipe); err != nil {
					return err
				}
				fmt.Fprintf(p.out, "\nLoaded %s:\n%s\n\n", s.Name, describeSpec(env.root, s))
				review = p.yesNo("Change anything?", false)
				if !review {
					return nil
				}
			}
		}
		review = review || s.Name == ""
	}

	// Name.
	if s.Name == "" || review {
		inst := installedImages(env.installedDir)
		help := "The name you will use with `scuro create -from`. Lowercase letters, digits, - and _."
		if len(inst) > 0 {
			help += "\nAlready installed (reusing a name replaces that image): " + strings.Join(inst, ", ")
		}
		p.heading("What should the image be called?", help)
		for {
			s.Name = p.line("Image name", s.Name)
			if imagebuild.ValidName(s.Name) {
				break
			}
			term.UIWarn(p.out, "%q is not a valid name. Use lowercase letters, digits, - and _", s.Name)
			s.Name = ""
			if p.eof {
				break
			}
		}
	}

	// Kernel.
	if s.Kernel == "" || review {
		p.heading("Which kernel should the VM boot?", "Use an installed signed kernel (cpu or gpu), or explicitly choose a custom vmlinuz file.")
		var opts []option
		def := -1
		for _, k := range kernelCandidates(env.root) {
			opts = append(opts, option{k, "available"})
		}
		if s.Kernel != "" {
			opts = append([]option{{s.Kernel, "current"}}, opts...)
		}
		if len(opts) == 0 {
			fmt.Fprintln(p.out, "  None found (see scuro help guide getting-started)")
		} else {
			def = 0
		}
		idx, text := p.choose(opts, def, "type cpu, gpu, or a custom vmlinuz path", checkKernel)
		if idx >= 0 {
			s.Kernel = opts[idx].label
		} else {
			s.Kernel = text
		}
	}

	// Packages.
	if len(s.Packages) == 0 || review {
		help := "Programs to install in the image, from the Debian snapshot of this build, e.g. openssh-server git."
		if bp := basePackages(env.root); len(bp) > 0 {
			help += "\nAlready included: " + strings.Join(bp, ", ") + "."
		}
		p.heading("Do you need any extra software in the image?", help)
		for {
			got := strings.Fields(p.line("Packages, separated by spaces (Enter for none)", strings.Join(s.Packages, " ")))
			bad := ""
			for _, pk := range got {
				probe := imagebuild.Spec{Name: "x", Kernel: "x", Packages: []string{pk}}
				if probe.Validate() != nil {
					bad = pk
					break
				}
			}
			if bad == "" {
				s.Packages = got
				break
			}
			term.UIWarn(p.out, "%q is not a valid package name", bad)
			if p.eof {
				break
			}
		}
	}

	// Components.
	if len(s.Packages) > 0 && (len(s.Repos) == 0 || review) {
		p.heading("Are any of those outside Debian's main archive?",
			"Some packages (CUDA libraries, for example) live in other parts of the archive: contrib or non-free.")
		cur := strings.Join(s.Repos, " ")
		opts := []option{{"no, all from main", ""}, {"yes, non-free", ""}}
		def := 0
		if cur == "non-free" {
			def = 1
		}
		idx, text := p.choose(opts, def, "type other component names, separated by spaces", func(t string) error {
			probe := imagebuild.Spec{Name: "x", Kernel: "x", Repos: strings.Fields(t)}
			return probe.Validate()
		})
		switch {
		case idx == 0:
			s.Repos = nil
		case idx == 1:
			s.Repos = []string{"non-free"}
		default:
			s.Repos = strings.Fields(text)
		}
	}

	// GPU.
	if s.NVIDIA == "" || review {
		p.heading("Will the VM use the GPU?",
			"If yes, the image gets the NVIDIA driver. Its version has to match the guest modules you built with\nimages/gpu/build-nvidia-modules.sh. Scuro found these:")
		opts := []option{{"no GPU", ""}}
		def := 0
		vs := imagebuild.NVIDIAVersions(env.root)
		for _, v := range vs {
			opts = append(opts, option{"yes, NVIDIA " + v, "modules built"})
			if v == s.NVIDIA {
				def = len(opts) - 1
			}
		}
		if len(vs) == 0 {
			fmt.Fprintln(p.out, "  None found (build/nvidia is empty)")
		}
		idx, text := p.choose(opts, def, "type a driver version, e.g. 595.112.07", func(t string) error {
			probe := imagebuild.Spec{Name: "x", Kernel: "x", NVIDIA: t}
			return probe.Validate()
		})
		switch {
		case idx == 0:
			s.NVIDIA = ""
		case idx > 0:
			s.NVIDIA = vs[idx-1]
		default:
			s.NVIDIA = text
		}
	}

	// Workload.
	if s.Workload == "" || review {
		p.heading("What should the VM run when it starts?",
			"This is a workload file: JSON naming the program, its arguments and the user it runs as.\nThe VM powers off when that program ends, so a VM you want to keep running needs a long-running program.\nScuro found these in the source tree:")
		var opts []option
		opts = append(opts, option{"the built-in network check", "fetches https://example.com, prints the result, then the VM powers off"})
		def := 0
		for _, w := range workloadFiles(env.root) {
			opts = append(opts, option{w, ""})
			if w == s.Workload {
				def = len(opts) - 1
			}
		}
		if s.Workload != "" && def == 0 {
			opts = append(opts, option{s.Workload, "current"})
			def = len(opts) - 1
		}
		idx, text := p.choose(opts, def, "type the path to another workload file", checkFile("workload file"))
		switch {
		case idx == 0:
			s.Workload = ""
		case idx > 0:
			s.Workload = opts[idx].label
		default:
			s.Workload = text
		}
	}

	// Copied-in files.
	if len(s.Files) == 0 && len(s.Trees) == 0 || review {
		p.heading("Do you need to copy your own programs or directories into the image?",
			"Examples: a program you built, or a directory of config files. Skip this if the packages are enough.")
		if len(s.Files)+len(s.Trees) > 0 {
			fmt.Fprintf(p.out, "Currently: %d %s and %d %s, kept as they are.\n", len(s.Files), term.Plural(len(s.Files), "program", "programs"), len(s.Trees), term.Plural(len(s.Trees), "directory", "directories"))
		}
		for p.yesNo("Add a program (single file)?", false) {
			src := p.line("Path of the program on this machine", "")
			dest := p.line("Where it goes inside the image (absolute path, e.g. /usr/lib/scuro/myprog)", "")
			f := imagebuild.File{Src: src, Dest: dest}
			probe := imagebuild.Spec{Name: "x", Kernel: "x", Files: []imagebuild.File{f}}
			if err := probe.Validate(); err != nil {
				term.UIWarn(p.out, "%v", err)
				continue
			}
			if err := checkFile("file")(src); err != nil {
				term.UIWarn(p.out, "%v", err)
				continue
			}
			s.Files = append(s.Files, f)
		}
		for p.yesNo("Add a directory (copied over the image's /)?", false) {
			t := p.line("Path of the directory", "")
			if st, err := os.Stat(t); err != nil || !st.IsDir() {
				term.UIWarn(p.out, "%s is not a directory", t)
				continue
			}
			s.Trees = append(s.Trees, t)
		}
	}

	// SSH login.
	if s.LoginHome == "" || review {
		p.heading("Will you log into the VM with ssh?",
			"If yes, the workload user gets a home directory and a login shell instead of no home directory and no login shell.")
		if p.yesNo("Allow login?", s.LoginHome != "") {
			if s.LoginHome == "" {
				s.LoginHome = "/scratch"
			}
		} else {
			s.LoginHome = ""
		}
	}
	return nil
}

func atoiSmall(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' || n > 1000 {
			return -1
		}
		n = n*10 + int(c-'0')
	}
	if s == "" {
		return -1
	}
	return n
}
