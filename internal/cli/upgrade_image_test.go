package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/imagebuild"
	"scuro/internal/imagesig"
	"scuro/internal/kernelstore"
	"scuro/internal/recipe"
	"scuro/internal/upgrade"
)

const (
	oldSnapshot = "20261201T000000Z"
	newSnapshot = "20261227T000000Z"
)

// rebuildHost is a host with the recipes of Scuro and an installed image that
// the isolated builder made from the recipe spec.
func rebuildHost(t *testing.T, change func(*recipe.Record)) (*imageRebuilds, helperipc.ImageInfo) {
	t.Helper()
	k, dir, manifest, key, warnings := builtImage(t)
	root := t.TempDir()
	write := func(path string, data []byte) {
		t.Helper()
		path = filepath.Join(root, path)
		os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"images/workbench/spec.json", "images/workbench/workload.json"} {
		data, err := os.ReadFile(filepath.Join("../..", path))
		if err != nil {
			t.Fatal(err)
		}
		write(path, data)
	}
	defaults, err := json.Marshal(imagebuild.Defaults{Version: 1, Release: "trixie", Snapshot: newSnapshot, SourceDateEpoch: 1798329600, Packages: []string{"ca-certificates"}})
	if err != nil {
		t.Fatal(err)
	}
	write(imagebuild.DefaultsFile, defaults)

	b := &imagebuild.Builder{Root: root}
	shipped, err := imagebuild.LoadSpec(filepath.Join(root, "images/workbench/spec.json"))
	if err != nil {
		t.Fatal(err)
	}
	shipped.Snapshot = oldSnapshot
	r, err := b.ResolveBuilderPreview(*shipped)
	if err != nil {
		t.Fatal(err)
	}
	k.record.Inputs.Spec = r.Spec
	if k.record.Inputs.WorkloadSHA256, err = workloadDigest(r); err != nil {
		t.Fatal(err)
	}
	if change != nil {
		change(&k.record)
	}
	k.installed = func(string) (string, error) { return manifest, nil }
	if k.published(dir, "zstd")(nil); warnings.Len() > 0 {
		t.Fatal(warnings)
	}
	return &imageRebuilds{root: root, store: k.store, keys: []imagesig.PublicKey{key}, signer: key, agent: "agent-2",
		lookPath: func(name string) (string, error) { return "/usr/bin/" + name, nil },
		kernel: func(*imagebuild.Resolved) *kernelstore.Info {
			return &kernelstore.Info{Manifest: kernelstore.Manifest{Version: "6.18.71-scuro-cpu", KernelSHA256: "k2"}}
		},
		debian: &helperipc.ImageInfo{Name: "debian", Release: 8, MinRelease: 8},
	}, helperipc.ImageInfo{Name: "workbench", Release: 3, Manifest: manifest, Publisher: key.ID, Kernel: "6.18.60-scuro-cpu", KernelSHA256: "k", AgentSHA256: "a"}
}

func TestRebuildPlanStates(t *testing.T) {
	type host = imageRebuilds
	for name, c := range map[string]struct {
		saved    func(*recipe.Record)
		change   func(*host, *helperipc.ImageInfo)
		packages bool
		state    upgrade.RebuildState
		problem  string
		snapshot string
		newer    string
	}{
		"the saved recipe":               {state: upgrade.Rebuildable, snapshot: oldSnapshot, newer: newSnapshot},
		"the saved recipe, new packages": {packages: true, state: upgrade.Rebuildable, snapshot: newSnapshot},
		"an own recipe": {saved: func(r *recipe.Record) {
			r.Origin = recipe.Origin{Options: []string{"package"}}
			r.Inputs.Spec.Packages = []string{"vim"}
		}, state: upgrade.Rebuildable, snapshot: oldSnapshot, newer: newSnapshot},
		"an own recipe, new packages": {saved: func(r *recipe.Record) {
			r.Origin = recipe.Origin{Options: []string{"package"}}
			r.Inputs.Spec.Packages = []string{"vim"}
		}, packages: true, state: upgrade.Rebuildable, snapshot: newSnapshot},
		"no saved recipe":            {change: func(h *host, _ *helperipc.ImageInfo) { h.store.Dir = filepath.Join(t.TempDir(), "recipes") }, state: upgrade.NeedsReview, problem: "No recipe is saved", snapshot: newSnapshot},
		"no recipe at all":           {change: func(_ *host, im *helperipc.ImageInfo) { im.Name = "mine" }, state: upgrade.Blocked, problem: "add -root DIR"},
		"another build is installed": {change: func(_ *host, im *helperipc.ImageInfo) { im.Manifest = "sha256:" + strings.Repeat("0", 64) }, state: upgrade.NeedsReview, problem: "another build", snapshot: oldSnapshot, newer: newSnapshot},
		"signed by another key":      {change: func(_ *host, im *helperipc.ImageInfo) { im.Publisher = "other" }, state: upgrade.NeedsReview, problem: "is not signed with the key of this image", snapshot: newSnapshot},
		"another workload":           {saved: func(r *recipe.Record) { r.Inputs.WorkloadSHA256 = "sha256:" + strings.Repeat("1", 64) }, state: upgrade.NeedsReview, problem: "another version of the workbench workload", snapshot: oldSnapshot, newer: newSnapshot},
		"no kernel": {change: func(h *host, _ *helperipc.ImageInfo) {
			h.kernel = func(*imagebuild.Resolved) *kernelstore.Info { return nil }
		}, state: upgrade.Blocked, problem: "needs the signed CPU kernel", snapshot: oldSnapshot, newer: newSnapshot},
		"no builder image":             {change: func(h *host, _ *helperipc.ImageInfo) { h.debian = nil }, state: upgrade.Blocked, problem: "needs the installed image debian", snapshot: oldSnapshot, newer: newSnapshot},
		"the builder image is too old": {change: func(h *host, _ *helperipc.ImageInfo) { h.debian.MinRelease = 9 }, state: upgrade.Blocked, problem: "Its release is 8, and the minimum is 9", snapshot: oldSnapshot, newer: newSnapshot},
		"a program is missing": {change: func(h *host, _ *helperipc.ImageInfo) {
			h.lookPath = func(string) (string, error) { return "", errors.New("no") }
		}, state: upgrade.Blocked, problem: "mkfs.erofs, veritysetup, sudo", snapshot: oldSnapshot, newer: newSnapshot},
		"the key is not for this name": {change: func(h *host, _ *helperipc.ImageInfo) { h.keys[0].Scope = []string{"other"} }, state: upgrade.Blocked, problem: "scuro image key-status -name workbench", snapshot: newSnapshot},
	} {
		t.Run(name, func(t *testing.T) {
			h, im := rebuildHost(t, c.saved)
			if c.change != nil {
				c.change(h, &im)
			}
			p := h.plan(im, c.packages)
			if p.State != c.state || !strings.Contains(strings.Join(p.Problems, "\n"), c.problem) || p.Snapshot != c.snapshot || p.NewerSnapshot != c.newer || p.NewPackages != c.packages {
				t.Fatalf("%+v", p.ImageRebuild)
			}
			if p.State == upgrade.Rebuildable && (len(p.Problems) > 0 || p.Signer != im.Publisher || p.KernelSHA256 != "k2" || p.AgentSHA256 != "agent-2" || p.compression != "zstd") {
				t.Errorf("%+v", p)
			}
			if p.resolved == nil {
				return
			}
			want := []string{"vim"} // new packages do not change an own recipe
			if !p.origin.Custom() {
				want = []string{"python3", "git"}
			}
			for _, name := range want {
				if !slices.Contains(p.resolved.Spec.Packages, name) {
					t.Errorf("packages %v", p.resolved.Spec.Packages)
				}
			}
		})
	}
}

// Everything that goes into the build changes what a person reviews, and
// nothing else does.
func TestRebuildReview(t *testing.T) {
	h, im := rebuildHost(t, nil)
	first := h.plan(im, false)
	if again := h.plan(im, false); again.Review == "" || again.Review != first.Review {
		t.Fatalf("%q, then %q", first.Review, again.Review)
	}
	seen := []string{first.Review}
	for name, change := range map[string]func() func(){
		"the agent":  func() func() { h.agent = "agent-3"; return func() { h.agent = "agent-2" } },
		"the signer": func() func() { old := h.signer.ID; h.signer.ID = "other"; return func() { h.signer.ID = old } },
		"the kernel": func() func() {
			old := h.kernel
			h.kernel = func(*imagebuild.Resolved) *kernelstore.Info {
				return &kernelstore.Info{Manifest: kernelstore.Manifest{KernelSHA256: "k3"}}
			}
			return func() { h.kernel = old }
		},
	} {
		undo := change()
		if p := h.plan(im, false); slices.Contains(seen, p.Review) {
			t.Errorf("%s does not change the review", name)
		} else {
			seen = append(seen, p.Review)
		}
		undo()
	}
	if p := h.plan(im, true); slices.Contains(seen, p.Review) {
		t.Error("new packages do not change the review")
	}
	other := im
	other.Manifest = "sha256:" + strings.Repeat("0", 64)
	if p := h.plan(other, false); p.Review == "" || slices.Contains(seen, p.Review) {
		t.Error("another installed build does not change the review")
	}
	h.debian.Release++
	if p := h.plan(im, false); p.Review != first.Review {
		t.Error("the release of the builder is no part of the review")
	}
}

// A rebuild with the same inputs is another one to review when Scuro is less sure of
// it than before.
func TestRebuildNeedsAnotherReview(t *testing.T) {
	// The saved recipe and the one of Scuro make the same image.
	h, im := rebuildHost(t, func(r *recipe.Record) { r.Inputs.Compression = "lz4" })
	saved := h.store.Dir
	sure := h.plan(im, true)
	h.store.Dir = filepath.Join(t.TempDir(), "recipes")
	fallback := h.plan(im, true)
	if sure.State != upgrade.Rebuildable || fallback.State != upgrade.NeedsReview ||
		!reflect.DeepEqual(sure.resolved.Spec, fallback.resolved.Spec) || sure.compression != fallback.compression {
		t.Fatalf("%+v\n%+v", sure, fallback)
	}
	if sure.Review == "" || fallback.Review == "" || sure.Review == fallback.Review {
		t.Errorf("the same review without the saved recipe: %q, %q", sure.Review, fallback.Review)
	}
	if again := h.plan(im, true); again.Review != fallback.Review {
		t.Error("a second look at the same rebuild is another review")
	}
	h.store.Dir = saved
	if again := h.plan(im, true); again.Review != sure.Review {
		t.Error("the same rebuild has another review when the saved recipe is back")
	}
}

// Programs get what the text shows, so that a review is possible without it.
func TestRebuildChanges(t *testing.T) {
	h, im := rebuildHost(t, func(r *recipe.Record) {
		r.Inputs.Spec.Packages = append(slices.Clone(r.Inputs.Spec.Packages[1:]), "tmux")
	})
	c := h.plan(im, false).Changes
	if c == nil || !c.Known || len(c.Added) > 0 || len(c.Removed) > 0 || !slices.Contains(c.Packages, "tmux") || c.Debian != "trixie" || !c.AgentChanges ||
		c.Kernel.Installed != "6.18.60-scuro-cpu" || c.Kernel.New != "6.18.71-scuro-cpu" || !c.Kernel.Changes {
		t.Errorf("the same packages: %+v", c)
	}
	if b := c.Builder; b.VCPUs != 2 || b.MemoryMiB != 2048 || b.VaultMiB != 6144 || !slices.Equal(b.Reads, []string{"deb.debian.org", "snapshot.debian.org"}) {
		t.Errorf("the builder: %+v", b)
	}
	if c = h.plan(im, true).Changes; len(c.Added) != 1 || !slices.Equal(c.Removed, []string{"tmux"}) {
		t.Errorf("new packages: %+v", c)
	}
	im.KernelSHA256, im.AgentSHA256 = "k2", "agent-2"
	h.store.Dir = filepath.Join(t.TempDir(), "recipes")
	if c = h.plan(im, false).Changes; c.Known || c.Kernel.Changes || c.AgentChanges || len(c.Added) > 0 || len(c.Packages) == 0 {
		t.Errorf("no saved recipe: %+v", c)
	}
	h, im = rebuildHost(t, nil)
	im.Manifest = "sha256:" + strings.Repeat("0", 64)
	if c = h.plan(im, true).Changes; c.Known || len(c.Added) > 0 || len(c.Removed) > 0 {
		t.Errorf("the recipe of another build does not describe the installed one: %+v", c)
	}
	h, im = rebuildHost(t, func(r *recipe.Record) { r.Inputs.Spec.Architecture = "arm64" })
	p := h.plan(im, false)
	if p.State != upgrade.Blocked || p.Changes.Programs != "arm64" || !strings.Contains(strings.Join(p.Problems, " "), "kernel cannot run programs for arm64") {
		t.Errorf("programs for ARM and an old kernel: %+v", p.ImageRebuild)
	}
	h.kernel = func(*imagebuild.Resolved) *kernelstore.Info {
		return &kernelstore.Info{Manifest: kernelstore.Manifest{Version: "6.18.71-scuro-cpu", KernelSHA256: "k2"}, Programs: []string{"arm64"}}
	}
	for _, packages := range []bool{false, true} {
		if p := h.plan(im, packages); p.State != upgrade.Rebuildable || p.resolved.Spec.Architecture != "arm64" || p.resolved.Spec.Name != im.Name {
			t.Errorf("programs for ARM, new packages %v: %+v", packages, p.ImageRebuild)
		}
	}
	im.Name = "mine"
	if p := h.plan(im, false); p.Changes != nil || p.Review != "" {
		t.Errorf("no recipe at all: %+v", p.ImageRebuild)
	}
}

// A Scuro directory does not change what an image from the isolated builder is
// made from, unless the command names both the image and the directory.
func TestSourceDirectoryDoesNotReplaceARecipe(t *testing.T) {
	gone := func(h *imageRebuilds, _ *helperipc.ImageInfo) { h.store.Dir = filepath.Join(t.TempDir(), "recipes") }
	for name, c := range map[string]struct {
		change     func(*imageRebuilds, *helperipc.ImageInfo)
		noHost     bool
		hostErr    error
		o          upgradeOptions
		want       upgrade.RebuildState // "": the build file
		problem    string
		substitute bool
	}{
		"a saved recipe":                 {want: upgrade.Rebuildable},
		"a saved recipe, chosen":         {o: upgradeOptions{image: "workbench"}, want: upgrade.Rebuildable},
		"a saved recipe, all with -root": {o: upgradeOptions{root: "/src"}, want: upgrade.Rebuildable},
		"no saved recipe":                {change: gone, want: upgrade.NeedsReview, problem: "No recipe is saved"},
		"another signer": {change: func(_ *imageRebuilds, im *helperipc.ImageInfo) { im.Publisher = "other" }, want: upgrade.NeedsReview,
			problem: "not signed with the key"},
		"the build file is chosen": {o: upgradeOptions{image: "workbench", root: "/src"}, substitute: true},
		"an image of the source":   {change: func(h *imageRebuilds, im *helperipc.ImageInfo) { gone(h, im); im.Name = "mine" }},
		"no installed recipes":     {noHost: true, want: upgrade.Blocked, problem: "files of the isolated builder are not installed"},
		"an unreadable host":       {noHost: true, hostErr: errors.New("no access"), want: upgrade.Blocked, problem: "no access"},
	} {
		t.Run(name, func(t *testing.T) {
			h, im := rebuildHost(t, nil)
			if c.change != nil {
				c.change(h, &im)
			}
			u := &upgrader{rebuilds: h, rebuildsErr: c.hostErr, o: c.o, specs: map[string]string{"workbench": "/src/images/workbench/spec.json", "mine": "/src/images/mine/spec.json"}}
			if c.noHost {
				u.rebuilds = nil
			}
			got := u.rebuild(im)
			if c.want == "" {
				if got != nil || (u.substitute != "") != c.substitute {
					t.Fatalf("%+v, substitute %q", got, u.substitute)
				}
				return
			}
			if got == nil || got.State != c.want || !strings.Contains(strings.Join(got.Problems, "\n"), c.problem) || u.substitute != "" {
				t.Fatalf("%+v, substitute %q", got, u.substitute)
			}
			// The general upgrade never builds such an image by itself.
			p := upgrade.Make(upgrade.Facts{Agent: "new", Source: true, Images: []upgrade.Image{{Name: im.Name, Local: true, Spec: true, Agent: "old", Rebuild: got}}}, upgrade.Options{})
			if i, _ := p.Find(upgrade.Images, im.Name); i.Ready() || i.Action != upgrade.Manual || !strings.Contains(i.Note, "-root DIR") {
				t.Errorf("%+v", i)
			}
		})
	}
	// The Debian image has an operating system, which only the source builds.
	h, im := rebuildHost(t, nil)
	data, err := os.ReadFile("../../images/debian/spec.json")
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(h.root, "images", "debian")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "spec.json"), data, 0o644)
	gone(h, nil)
	im.Name = "debian"
	u := &upgrader{rebuilds: h, specs: map[string]string{"debian": "/src/images/debian/spec.json"}}
	if got := u.rebuild(im); got != nil {
		t.Errorf("debian: %+v", got)
	}
}

func TestShowRebuildSaysWhatChanges(t *testing.T) {
	show := func(packages bool, change func(*imageRebuilds, *helperipc.ImageInfo)) string {
		h, im := rebuildHost(t, func(r *recipe.Record) {
			r.Inputs.Spec.Packages = append(slices.Clone(r.Inputs.Spec.Packages[1:]), "tmux")
		})
		if change != nil {
			change(h, &im)
		}
		var out bytes.Buffer
		u := &upgrader{out: &out, rebuilds: h, o: upgradeOptions{packages: packages}, facts: &app.UpgradeFacts{Facts: upgrade.Facts{
			Machines: []upgrade.Machine{{Name: "web", Image: "workbench"}, {Name: "other-vm", Image: "debian"}}}}}
		u.rebuild(im)
		u.showRebuild(upgrade.Item{Name: "workbench"})
		return strings.Join(strings.Fields(out.String()), " ")
	}
	has := func(name, text string, want ...string) {
		t.Helper()
		for _, w := range want {
			if !strings.Contains(text, w) {
				t.Errorf("%s: no %q in\n%s", name, w, text)
			}
		}
	}
	text := show(false, nil)
	has("the same packages", text, "Recipe workbench of Scuro", "Kernel 6.18.60-scuro-cpu to 6.18.71-scuro-cpu", "Guest Agent From This Scuro Version",
		"Packages Debian trixie, archive date 2026-12-01 (no change)", "Newer Archive 2026-12-27. To use it, add -update-packages", "2 vCPUs and 2 GiB", "deb.debian.org and snapshot.debian.org", "Used By web")
	if strings.Contains(text, "Added") || strings.Contains(text, "Removed") || strings.Contains(text, "other-vm") {
		t.Errorf("the packages stay the same:\n%s", text)
	}
	text = show(true, nil)
	has("new packages", text, "archive date 2026-12-27", "Added", "Removed tmux")
	if strings.Contains(text, "(no change)") || strings.Contains(text, "Newer Archive") {
		t.Errorf("new packages:\n%s", text)
	}
	text = show(false, func(h *imageRebuilds, im *helperipc.ImageInfo) {
		h.store.Dir = filepath.Join(t.TempDir(), "recipes")
		im.Kernel, im.AgentSHA256 = "6.18.71-scuro-cpu", "agent-2"
	})
	has("no saved recipe", text, "Kernel 6.18.71-scuro-cpu (same version, new build)", "From This Scuro Version (no change)", "Package List", "Warning: No recipe is saved for this image")
	text = show(false, func(_ *imageRebuilds, im *helperipc.ImageInfo) { im.Manifest = "sha256:" + strings.Repeat("0", 64) })
	has("the recipe of another build", text, "archive date 2026-12-01", "Package List", "tmux", "Warning: The saved recipe is for another build of this image")
	if strings.Contains(text, "2026-12-01 (no change)") {
		t.Errorf("nobody knows the packages of the installed build:\n%s", text)
	}
}
