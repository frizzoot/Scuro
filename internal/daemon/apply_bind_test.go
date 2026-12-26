package daemon

import (
	"slices"
	"strings"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

// An apply bound to a preview is refused once the VM restarts or its policy
// changes, and goes through while both are as the preview saw them.
func TestApplyBoundToThePreview(t *testing.T) {
	d, _ := newLife(t)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}))
	wider := strings.Replace(pol, `"network":{}`, `"network":{"egress":[{"host":"example.com","ports":[443],"access":"full"}]}`, 1)
	other := strings.Replace(pol, `"network":{}`, `"network":{"egress":[{"host":"example.org","ports":[443],"access":"full"}]}`, 1)

	preview := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: wider, DryRun: true}))
	if preview.Apply == nil || preview.Apply.Base == "" {
		t.Fatalf("preview has no base: %+v", preview.Apply)
	}
	// Someone else changes the policy in force after the preview.
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: other}))
	if r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: wider, ApplyBase: preview.Apply.Base}); r.Error == "" {
		t.Fatal("an apply bound to an old preview went through")
	}
	if v, _ := d.VMs.ByName("demo"); v.Pol().Network.Egress[0].Host != "example.org" {
		t.Fatal("the stale apply changed the rules")
	}

	// A restart is another instance, even with the same policy.
	preview = must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: wider, DryRun: true}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}))
	if r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: wider, ApplyBase: preview.Apply.Base}); r.Error == "" {
		t.Fatal("an apply previewed on the running VM was saved for the stopped one")
	}
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStartSaved, Name: "demo"}))
	if r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: wider, ApplyBase: preview.Apply.Base}); r.Error == "" {
		t.Fatal("an apply previewed on an earlier instance went through")
	}

	// A fresh preview applies.
	preview = must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: wider, DryRun: true}))
	r := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: wider, ApplyBase: preview.Apply.Base}))
	if r.Apply == nil || !r.Apply.Live || len(r.Apply.Changes) == 0 {
		t.Fatalf("bound apply: %+v", r.Apply)
	}

	// The dashboard's list carries the same base as a preview.
	preview = must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: other, DryRun: true}))
	list := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpPolicies}))
	if len(list.Policies) != 1 || list.Policies[0].Base != preview.Apply.Base {
		t.Fatalf("policy list base %+v, preview base %q", list.Policies, preview.Apply.Base)
	}
}

// A stopped VM's saved definition binds the same way.
func TestSavedApplyBoundToThePreview(t *testing.T) {
	d, _ := newLife(t)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}))
	more := strings.Replace(pol, `"memory_mib":64`, `"memory_mib":128`, 1)
	capped := strings.Replace(pol, `"network":{}`, `"network":{"bandwidth":{"up_mbit":5}}`, 1)
	preview := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: more, DryRun: true}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: capped}))
	if r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: more, ApplyBase: preview.Apply.Base}); r.Error == "" {
		t.Fatal("a stale apply replaced the saved policy")
	}
	if sv, _ := d.saved().Get("demo"); sv.Policy != capped {
		t.Fatal("the saved policy changed")
	}
}

// The preview of a stopped VM lists resource and boot changes with the
// network ones, so nothing that the next start applies is left out.
func TestSavedApplyListsEveryChange(t *testing.T) {
	d, _ := newLife(t)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}))
	edited := strings.Replace(pol, `"memory_mib":64`, `"memory_mib":128`, 1)
	edited = strings.Replace(edited, `"network":{}`, `"network":{"egress":[{"host":"example.com","ports":[443],"access":"full"}]}`, 1)
	r := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: edited, DryRun: true}))
	if r.Apply == nil {
		t.Fatal("no result")
	}
	for _, want := range []string{"~ resources.memory_mib 128, was 64", "+ egress to example.com:443"} {
		if !slices.Contains(r.Apply.Changes, want) {
			t.Errorf("changes lack %q: %q", want, r.Apply.Changes)
		}
	}
	memOnly := strings.Replace(pol, `"memory_mib":64`, `"memory_mib":128`, 1)
	r = must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: memOnly, DryRun: true}))
	if len(r.Apply.Changes) != 1 || r.Apply.Changes[0] != "~ resources.memory_mib 128, was 64" {
		t.Errorf("resource-only change: %q", r.Apply.Changes)
	}
}

func TestOnlyRemoves(t *testing.T) {
	net := func(s string) *policy.Network {
		p, err := policy.Parse([]byte(strings.Replace(pol, `"network":{}`, `"network":`+s, 1)))
		if err != nil {
			t.Fatal(err)
		}
		return &p.Network
	}
	old := net(`{"egress":[{"host":"a.example","ports":[443,80],"access":"full"},{"host":"b.example","ports":[443],"access":"full"}],"host_services":[{"port":8080}],"host_exec":true}`)
	for name, c := range map[string]struct {
		next string
		only bool
	}{
		"one port fewer":    {`{"egress":[{"host":"a.example","ports":[443],"access":"full"},{"host":"b.example","ports":[443],"access":"full"}],"host_services":[{"port":8080}],"host_exec":true}`, true},
		"rule and service":  {`{"egress":[{"host":"a.example","ports":[443,80],"access":"full"}],"host_exec":false}`, true},
		"service moved":     {`{"egress":[{"host":"a.example","ports":[443,80],"access":"full"}],"host_services":[{"port":8080,"address":"10.0.0.5"}],"host_exec":true}`, false},
		"read-only to full": {`{"egress":[{"host":"a.example","ports":[443,80],"access":"read_only"},{"host":"b.example","ports":[443],"access":"full"}],"host_services":[{"port":8080}],"host_exec":true}`, false},
		"limit changed":     {`{"egress":[{"host":"a.example","ports":[443,80],"access":"full"}],"host_services":[{"port":8080}],"host_exec":true,"bandwidth":{"up_mbit":5}}`, false},
		"new rule":          {`{"egress":[{"host":"c.example","ports":[443],"access":"full"}]}`, false},
	} {
		if got := onlyRemoves(old, net(c.next)); got != c.only {
			t.Errorf("%s: onlyRemoves = %v, want %v", name, got, c.only)
		}
	}
	// The moved service shows as a removal and an addition, with its address.
	lines := diffNetwork(old, net(`{"egress":[{"host":"a.example","ports":[443,80],"access":"full"},{"host":"b.example","ports":[443],"access":"full"}],"host_services":[{"port":8080,"address":"10.0.0.5"}],"host_exec":true}`))
	if !slices.Contains(lines, "- host service on 127.0.0.1:8080") || !slices.Contains(lines, "+ host service on 10.0.0.5:8080") {
		t.Errorf("moved service: %q", lines)
	}
}

// A stopped VM removed and created again under the same hostname, even with
// the same image, owner and policy, is another VM: a preview of the first
// one does not apply to the second.
func TestSavedApplyBoundToTheDefinition(t *testing.T) {
	d, _ := newLife(t)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpCreate, Policy: pol, Image: "base"}))
	wider := strings.Replace(pol, `"network":{}`, `"network":{"egress":[{"host":"example.com","ports":[443],"access":"full"}]}`, 1)
	preview := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: wider, DryRun: true}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpRemove, Name: "demo"}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpCreate, Policy: pol, Image: "base"}))
	if r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: wider, ApplyBase: preview.Apply.Base}); r.Error == "" {
		t.Fatal("a preview of a removed VM applied to its replacement")
	}
	if sv, _ := d.saved().Get("demo"); sv.Policy != pol {
		t.Fatal("the replacement's saved policy changed")
	}
	// The same definition, previewed again, takes the change.
	preview = must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: wider, DryRun: true}))
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: wider, ApplyBase: preview.Apply.Base}))
}

// A request that names its VM is refused when the policy is for another,
// and nothing changes.
func TestApplyRefusesAnotherVMsPolicyText(t *testing.T) {
	d, _ := newLife(t)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpCreate, Policy: pol, Image: "base"}))
	wider := strings.Replace(pol, `"network":{}`, `"network":{"egress":[{"host":"example.com","ports":[443],"access":"full"}]}`, 1)
	if r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Name: "other", Policy: wider}); r.Error == "" || !strings.Contains(r.Error, "not for the selected VM other") {
		t.Fatalf("mismatched target: %+v", r)
	}
	if sv, _ := d.saved().Get("demo"); sv.Policy != pol {
		t.Fatal("the saved policy changed")
	}
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Name: "demo", Policy: wider}))
}

// A preview of a running VM says when its saved policy differs, so a
// client can save rules that are live already.
func TestPreviewSaysTheSavedPolicyDiffers(t *testing.T) {
	d, _ := newLife(t)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}))
	r := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: pol, DryRun: true}))
	if r.Apply == nil || r.Apply.SavedDiffers || len(r.Apply.Changes) != 0 {
		t.Fatalf("same policy: %+v", r.Apply)
	}
	// The live rules stay; the saved policy is another one.
	sv, _ := d.saved().Get("demo")
	sv.Policy = strings.Replace(pol, `"network":{}`, `"network":{"egress":[{"host":"old.example","ports":[443],"access":"full"}]}`, 1)
	if err := d.saved().Put(sv); err != nil {
		t.Fatal(err)
	}
	r = must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: pol, DryRun: true}))
	if r.Apply == nil || !r.Apply.SavedDiffers || len(r.Apply.Changes) != 0 {
		t.Fatalf("saved policy differs: %+v", r.Apply)
	}
	// A1: the policy list says so too, so a route or project plan whose
	// rules in force are already as asked still saves them.
	differs := func() bool {
		for _, p := range must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpPolicies})).Policies {
			if p.Name == "demo" {
				return p.SavedDiffers
			}
		}
		t.Fatal("demo is not listed")
		return false
	}
	if !differs() {
		t.Fatal("the policy list does not say that the saved policy differs")
	}
	r = must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: pol, ApplyBase: r.Apply.Base}))
	if sv, _ := d.saved().Get("demo"); sv.Policy != pol || r.Apply.SaveFailed {
		t.Fatalf("the live rules were not saved: %+v", r.Apply)
	}
	if differs() {
		t.Fatal("the policy list still says that the saved policy differs")
	}
}

func TestApplyRefusesReplacedDefinition(t *testing.T) {
	a := SavedVM{Name: "web", Image: "debian", Definition: "first", Policy: "same"}
	b := a
	b.Definition = "second"
	if err := checkBase(savedBase(a), savedBase(b)); err == nil {
		t.Error("preview still accepted after replacement with different definition")
	}
}

// image.name only says which image a new VM boots. A policy that adds it, or
// names another image, still changes a running VM's network rules live, a
// change to the rest of the image section still needs a stop, and the VM
// keeps its image across a restart.
func TestImageNameDoesNotBlockAnApply(t *testing.T) {
	d, _ := newLife(t)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: pol, Image: "base"}))
	named := strings.Replace(pol, `"image":{"min_tier":"native"}`, `"image":{"name":"web","min_tier":"native"}`, 1)
	if r := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: named, DryRun: true})); r.Apply == nil || r.Apply.SavedDiffers || len(r.Apply.Changes) != 0 {
		t.Fatalf("image.name alone: %+v", r.Apply)
	}
	wider := strings.Replace(named, `"network":{}`, `"network":{"egress":[{"host":"example.com","ports":[443],"access":"full"}]}`, 1)
	if r := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: wider})); r.Apply == nil || !r.Apply.Live || len(r.Apply.Changes) == 0 {
		t.Fatalf("network change with image.name: %+v", r.Apply)
	}
	tier := strings.Replace(wider, `"min_tier":"native"`, `"min_tier":"oci","digests":["sha256:`+strings.Repeat("a", 64)+`"]`, 1)
	if r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: tier}); r.Error == "" || r.Apply == nil || !r.Apply.RequiresStop {
		t.Fatalf("a tier change went live: %+v", r)
	}

	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStop, Name: "demo"}))
	other := strings.Replace(wider, `"name":"web"`, `"name":"debian"`, 1)
	r := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: other, DryRun: true}))
	if r.Apply == nil || len(r.Apply.Changes) != 1 || r.Apply.Changes[0] != "~ policy text, with the same settings" {
		t.Fatalf("a stopped VM's image.name change: %+v", r.Apply)
	}
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStartSaved, Name: "demo"}))
	if sv, _ := d.saved().Get("demo"); sv.Image != "base" {
		t.Fatalf("the VM boots %q after a restart", sv.Image)
	}
}

// A running VM's live rules already have host commands; its saved policy
// does not. Saving the live rules grants them at the next start, so the
// preview reports that change and never calls it removal only, also when
// the live part of the change only removes access. A change to the saved
// policy after the preview refuses the bound apply.
func TestPreviewReportsASavedGrant(t *testing.T) {
	d, _ := newLife(t)
	exec := strings.Replace(pol, `"network":{}`, `"network":{"host_exec":true,"egress":[{"host":"example.com","ports":[443],"access":"full"}]}`, 1)
	must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpStart, Policy: exec, Image: "base"}))
	sv, _ := d.saved().Get("demo")
	sv.Policy = strings.Replace(pol, `"network":{}`, `"network":{"egress":[{"host":"example.com","ports":[443],"access":"full"}]}`, 1)
	if err := d.saved().Put(sv); err != nil {
		t.Fatal(err)
	}
	r := must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: exec, DryRun: true}))
	if r.Apply == nil || !r.Apply.SavedDiffers || r.Apply.SavedOnlyRemoves || r.Apply.OnlyRemoves || len(r.Apply.SavedChanges) == 0 {
		t.Fatalf("saved grant: %+v", r.Apply)
	}
	narrower := strings.Replace(pol, `"network":{}`, `"network":{"host_exec":true}`, 1)
	r = must(t, d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: narrower, DryRun: true}))
	if r.Apply == nil || len(r.Apply.Changes) == 0 || r.Apply.OnlyRemoves {
		t.Fatalf("live restriction that saves a grant: %+v", r.Apply)
	}
	base := r.Apply.Base
	sv, _ = d.saved().Get("demo")
	sv.Policy = pol
	if err := d.saved().Put(sv); err != nil {
		t.Fatal(err)
	}
	if r := d.DoAs(1000, helperipc.Request{Op: helperipc.OpApply, Policy: narrower, ApplyBase: base}); r.Error == "" {
		t.Fatal("applied after the saved policy changed since the preview")
	}
}
