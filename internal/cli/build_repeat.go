package cli

import (
	"flag"
	"reflect"
	"strings"

	"scuro/internal/imagebuild"
	"scuro/internal/term"
)

// repeatedBuild is a build that the user can repeat without questions, for the same
// image and the same policy.
type repeatedBuild struct {
	fs       *flag.FlagSet
	args     []string // as the user gave them
	spec     *imagebuild.Spec
	kernel   string // another one than the spec and the flags select, or ""
	unpinned bool
	plan     policyPlan
	shipped  bool // the recipe has a policy
	changed  bool // the answers made another image than the arguments select
}

// sameImage reports whether two specs make the same image, apart from the kernel.
func sameImage(a, b imagebuild.Spec) bool {
	a.Kernel, b.Kernel = "", ""
	return reflect.DeepEqual(a, b)
}

// command is the command that repeats the build. It keeps the arguments, because a
// recipe and its policy have settings without a flag. needsFile reports whether it
// uses the policy file that the build writes.
func (r repeatedBuild) command() (command string, needsFile bool) {
	set := map[string]bool{}
	r.fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	words, sep := []string{"scuro build -y"}, " "
	if r.changed {
		words, sep = append(words, specFlags(r.spec)...), " \\\n    "
		for _, name := range []string{"root", "backend", "compress", "key"} {
			if set[name] {
				words = append(words, "-"+name+" "+term.ShellWord(r.fs.Lookup(name).Value.String()))
			}
		}
		if r.fs.Lookup("no-install").Value.String() == "true" {
			words = append(words, "-no-install")
		}
	} else {
		words = append(words, r.keptArgs()...)
		if r.kernel != "" {
			words = append(words, "-kernel "+term.ShellWord(r.kernel))
		}
	}
	if r.unpinned && (r.changed || !set["unpinned"]) {
		words = append(words, "-unpinned")
	}
	policy, needsFile := r.policyArgs(set["no-policy"])
	return strings.Join(append(words, policy...), sep), needsFile
}

// keptArgs are the arguments without the flags for questions and for a preview.
func (r repeatedBuild) keptArgs() []string {
	var out []string
	for i := 0; i < len(r.args); i++ {
		name, _, hasValue := strings.Cut(strings.TrimLeft(r.args[i], "-"), "=")
		f := r.fs.Lookup(name)
		if !strings.HasPrefix(r.args[i], "-") || f == nil {
			out = append(out, term.ShellWord(r.args[i]))
			continue
		}
		if name == "dry-run" || name == "json" || name == "i" || name == "y" {
			continue
		}
		out = append(out, term.ShellWord(r.args[i]))
		isBool, ok := f.Value.(interface{ IsBoolFlag() bool })
		if !hasValue && !(ok && isBool.IsBoolFlag()) && i+1 < len(r.args) {
			i++
			out = append(out, term.ShellWord(r.args[i]))
		}
	}
	return out
}

// policyArgs are the arguments that give the policy of the build again.
func (r repeatedBuild) policyArgs(off bool) (args []string, needsFile bool) {
	p := r.plan
	switch {
	case p.action == policyReuse, off && !r.changed, p.action == policyWrite && !p.asked && !r.changed:
		return nil, false // the arguments do it, or the file that exists
	case p.action != policyWrite:
		return []string{"-no-policy"}, false
	case p.answers.base == nil && (r.changed || !r.shipped):
		return equivalentPolicyFlags(p.answers), false
	case p.answers.base != nil:
		// Flags cannot remove a setting of the policy that this one started from.
		copied, err := makePolicy(p.policy.Name, answersFromPolicy(p.answers.base))
		if err == nil && reflect.DeepEqual(copied, p.policy) {
			return []string{"-policy-from " + term.ShellWord(p.answers.from)}, false
		}
	}
	return []string{"-policy-from " + term.ShellWord(p.path)}, true
}

// specFlags is the flags-only form of a spec.
func specFlags(s *imagebuild.Spec) []string {
	var c []string
	add := func(name string, values ...string) {
		for _, v := range values {
			if v != "" {
				c = append(c, "-"+name+" "+term.ShellWord(v))
			}
		}
	}
	add("name", s.Name)
	add("arch", s.Programs())
	add("kernel", s.Kernel)
	add("release", s.Release)
	add("snapshot", s.Snapshot)
	add("repo", s.Repos...)
	add("package", s.Packages...)
	add("nvidia", s.NVIDIA)
	add("workload", s.Workload)
	for _, f := range s.Files {
		add("file", strings.TrimSuffix(f.Src+":"+f.Dest+":"+f.SHA256, ":"))
	}
	add("tree", s.Trees...)
	add("login", s.LoginHome)
	return c
}
