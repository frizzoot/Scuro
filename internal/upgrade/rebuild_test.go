package upgrade

import (
	"strings"
	"testing"
)

// portable is a host whose image came from the isolated builder.
func portable(state RebuildState, problems ...string) Facts {
	f := current()
	f.Source = false
	f.Images[0].Spec, f.Images[0].Agent = false, oldAgent
	f.Images[0].Rebuild = &ImageRebuild{State: state, Problems: problems}
	return f
}

func TestTheIsolatedBuilderOnlyBuildsAChosenImage(t *testing.T) {
	for _, c := range []struct {
		name            string
		f               Facts
		action, chosen  Action
		note, available string
		command         bool
	}{
		{"its recipe is saved", portable(Rebuildable), Manual, Rebuild, "from its saved recipe", "New Build", true},
		{"no proof", portable(NeedsReview, "No recipe is saved for this image"), Manual, Rebuild, "No recipe is saved for this image. After a review", "New Build", true},
		{"a program is missing", portable(Blocked, "One", "Two"), Manual, Manual, "One. Two", "", false},
	} {
		i := item(t, Make(c.f, Options{}), Images, "debian")
		if i.State != Outdated || i.Action != c.action || i.Ready() || !strings.Contains(i.Note, c.note) || (i.Command == "scuro upgrade -image debian") != c.command || i.Rebuild == nil {
			t.Errorf("%s: %+v", c.name, i)
		}
		p := Make(c.f, Options{Image: "debian"})
		if i := item(t, p, Images, "debian"); i.State != Outdated || i.Action != c.chosen || i.Available != c.available || i.Command != "" {
			t.Errorf("%s, chosen: %+v", c.name, i)
		}
		for _, i := range p.Items {
			if i.Component != Images && i.Component != Programs {
				t.Errorf("%s: %s %s is not chosen", c.name, i.Component, i.Name)
			}
		}
	}

	// Another image is not in the plan.
	f := portable(Rebuildable)
	f.Images = append(f.Images, Image{Name: "other", Local: true, Agent: oldAgent})
	if _, ok := Make(f, Options{Image: "debian"}).Find(Images, "other"); ok {
		t.Error("an image that was not chosen is in the plan")
	}
}

func TestANewerArchiveAloneIsNotOutOfDate(t *testing.T) {
	f := portable(Rebuildable)
	f.Images[0].Agent = newAgent
	f.Images[0].Rebuild.NewerSnapshot = "20270101T000000Z"
	for _, o := range []Options{{}, {Image: "debian"}} {
		if p := Make(f, o); p.Outdated() != 0 {
			t.Errorf("%+v", p.Items)
		}
	}
	f.Images[0].Rebuild.NewPackages = true
	if i := item(t, Make(f, Options{Image: "debian"}), Images, "debian"); i.Action != Rebuild || i.Reason != "A newer package archive is available" {
		t.Errorf("asked for: %+v", i)
	}
	if p := Make(f, Options{}); p.Outdated() != 0 {
		t.Errorf("only the chosen image takes new packages: %+v", p.Items)
	}
}
