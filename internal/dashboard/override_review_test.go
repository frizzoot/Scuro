package dashboard

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"scuro/internal/app"
)

const fullAPI = `{ "host": "api.example.com", "ports": [443], "access": "full" },`

// personalWithAPI is a personal Debian policy that adds host commands and
// full access to one more host.
func personalWithAPI(t *testing.T) *dashModel {
	t.Helper()
	return personalDebian(t, func(s string) string {
		s = strings.Replace(s, `"network": {`, `"network": {"host_exec":true,`, 1)
		return strings.Replace(s, `"egress": [`, `"egress": [`+fullAPI, 1)
	})
}

const apiLine = "Adds full access to api.example.com on port 443. Programs in the VM can send data there."

// The question says what changes, and a template setting that the form
// replaces is named as not used rather than as a change.
func TestOverrideReviewNamesChanges(t *testing.T) {
	m := personalWithAPI(t)
	o := m.nvOverrideReview()
	if o == nil || !slices.Contains(o.changes, apiLine) || !slices.Contains(o.changes, app.HostExecLine) || o.unused != nil {
		t.Fatalf("review: %+v", o)
	}
	press(m, "c")
	if m.mode != modeMenu || m.menu.sel != 0 || m.menu.items[0].label != "Cancel" {
		t.Fatalf("Cancel must be first and chosen: mode %v %+v", m.mode, m.menu.items)
	}
	info := strings.Join(m.menu.info, "\n")
	for _, want := range []string{"Your personal policy differs from the installed policy.", "For this VM:", apiLine} {
		if !strings.Contains(info, want) {
			t.Errorf("question lacks %q:\n%s", want, info)
		}
	}
	if !strings.Contains(m.menu.items[2].note, filepath.Join(app.SystemPolicyDir, "debian.json")) {
		t.Errorf("installed policy choice: %+v", m.menu.items[2])
	}
	press(m, "\x1b")

	// Internet None on the form replaces the template's internet rules.
	nvRow(m, nvInternet)
	pick(t, m, "None")
	o = m.nvOverrideReview()
	if o == nil || slices.Contains(o.changes, apiLine) || !slices.Contains(o.unused, apiLine) {
		t.Fatalf("a replaced template setting: %+v", o)
	}
	press(m, "c")
	info = strings.Join(m.menu.info, "\n")
	if !strings.Contains(info, "Not used for this VM, because the form's settings replace them:") {
		t.Errorf("question does not say the internet rule is not used:\n%s", info)
	}
}

// A personal copy whose only difference the form replaces makes the same
// VM, so nothing is asked.
func TestOverrideReviewReplacedOnly(t *testing.T) {
	m := personalDebian(t, func(s string) string {
		return strings.Replace(s, `"egress": [`, `"egress": [`+fullAPI, 1)
	})
	if m.nvOverrideReview() == nil {
		t.Fatal("a broader copy asks nothing")
	}
	nvRow(m, nvInternet)
	pick(t, m, "None")
	if o := m.nvOverrideReview(); o != nil {
		t.Fatalf("the same VM either way asks: %+v", o)
	}
}

// An approval holds only for the review that was shown: a form choice that
// changes it asks again.
func TestOverrideReviewApprovalFollowsChoices(t *testing.T) {
	m := personalWithAPI(t)
	m.nv.approved = m.nvOverrideReview().key // as Use Personal Policy records it
	nvRow(m, nvInternet)
	pick(t, m, "None")
	if a := press(m, "s"); a != nil || m.mode != modeMenu {
		t.Fatalf("changed review saved without asking: %+v mode %v", a, m.mode)
	}

	// A change to the installed policy changes the review too.
	m = personalWithAPI(t)
	key := m.nvOverrideReview().key
	installed, _ := m.nvInstalled(m.nv.tmpl)
	installed.Text = append(installed.Text, ' ')
	if m.nvOverrideReview().key == key {
		t.Error("the review key did not change with the installed policy")
	}
}

// Review Changes compares the two policies line by line.
func TestOverrideReviewCompares(t *testing.T) {
	m := personalWithAPI(t)
	m.h = 60
	press(m, "c")
	plainRender(m)
	pick(t, m, "Review Changes")
	out := plainRender(m)
	for _, want := range []string{"COMPARED WITH THE INSTALLED POLICY", `+     "host_exec": true`, `+         "host": "api.example.com"`} {
		if !strings.Contains(out, want) {
			t.Errorf("comparison lacks %q:\n%s", want, out)
		}
	}
	press(m, "\x1b")
	if m.nv.review || m.nv.compare {
		t.Error("Esc did not leave the comparison")
	}
	if out := plainRender(m); strings.Contains(out, "COMPARED WITH") {
		t.Errorf("v after a comparison still compares:\n%s", out)
	}
}

// In a small terminal the question scrolls, and a choice other than
// Cancel counts only once every line was shown.
func TestOverrideReviewNarrow(t *testing.T) {
	m := personalWithAPI(t)
	m.w, m.h = 40, 14
	press(m, "c")
	out := plainRender(m)
	if m.menu.infoPage == 0 {
		t.Fatalf("the question fits; make the window smaller:\n%s", out)
	}
	if a := pick(t, m, "Use Personal Policy"); a != nil || !strings.Contains(m.status, "Every change must be shown first") {
		t.Fatalf("chosen before every line was shown: %+v %q", a, m.status)
	}
	var seen []string
	for i := 0; i < 50 && !m.menu.infoSeen; i++ {
		out = plainRender(m)
		seen = append(seen, out)
		for _, l := range strings.Split(out, "\n") {
			if n := len([]rune(l)); n > 40 {
				t.Fatalf("line of %d cells in a 40-cell window: %q", n, l)
			}
		}
		press(m, "\x1b[6~")
	}
	plainRender(m)
	all := regexp.MustCompile(`\s+`).ReplaceAllString(strings.Join(seen, " "), " ")
	for _, word := range []string{"api.example.com", "commands", "installed policy"} {
		if !strings.Contains(all, word) {
			t.Errorf("never shown: %q", word)
		}
	}
	if a := pick(t, m, "Use Personal Policy"); a == nil || a.Req.Op != opNewVMStart {
		t.Fatalf("not chosen after every line was shown: %+v %q", a, m.status)
	}
}

// A difference no line names is shown in full in the question itself, so
// it is read before a choice counts.
func TestOverrideReviewIncomplete(t *testing.T) {
	m := personalWithAPI(t)
	o := m.nvOverrideReview()
	o.compare = []string{`- "a": 1`, `+ "a": 2`}
	m.nvAskOverride(false, false, o)
	info := strings.Join(m.menu.info, "\n")
	for _, want := range []string{"Other settings differ too.", `+ "a": 2`} {
		if !strings.Contains(info, want) {
			t.Errorf("question lacks %q:\n%s", want, info)
		}
	}
}

// A personal copy with many more rules is compared in full: the last added
// rule is reached by scrolling, and opening, scrolling and closing the
// comparison approves nothing.
func TestOverrideReviewLarge(t *testing.T) {
	var hosts strings.Builder
	for i := range 200 {
		fmt.Fprintf(&hosts, `{ "host": "h%03d.example.com", "ports": [443], "access": "full" },`, i)
	}
	m := personalDebian(t, func(s string) string {
		return strings.Replace(s, `"egress": [`, `"egress": [`+hosts.String(), 1)
	})
	m.h = 30
	o := m.nvOverrideReview()
	if o == nil {
		t.Fatal("no review for a larger copy")
	}
	press(m, "c")
	for i := 0; i < 100 && !m.menu.infoSeen; i++ {
		plainRender(m)
		press(m, "\x1b[6~")
	}
	plainRender(m)
	pick(t, m, "Review Changes")
	if !m.nv.compare {
		t.Fatalf("Review Changes did not open: %q", m.status)
	}
	var all strings.Builder
	for i := 0; i < 400; i++ {
		all.WriteString(plainRender(m))
		press(m, "\x1b[6~")
	}
	for _, want := range []string{`"h000.example.com"`, `"h199.example.com"`} {
		if !strings.Contains(all.String(), want) {
			t.Errorf("never shown: %s", want)
		}
	}
	press(m, "\x1b")
	if m.nv.approved == o.key {
		t.Error("reading the comparison approved the personal policy")
	}
}
