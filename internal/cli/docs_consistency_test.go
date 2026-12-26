package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func readDoc(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func docFiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("../../docs/*.md")
	if err != nil || len(files) == 0 {
		t.Fatal("no docs found", err)
	}
	return append(files, "../../README.md", "../../SECURITY.md")
}

// One word for one thing: "agent" alone is ambiguous, so the docs say "guest
// agent" (PID 1 in a guest) or "AI agent" (a harness's model).
func TestDocsNameWhichAgent(t *testing.T) {
	bare := regexp.MustCompile(`\b(the|The|an|An|its|Its) agent\b`)
	for _, f := range docFiles(t) {
		b, _ := os.ReadFile(f)
		for i, l := range strings.Split(string(b), "\n") {
			if bare.MatchString(l) {
				t.Errorf("%s:%d says a bare \"agent\"; write \"guest agent\" or \"AI agent\": %s", filepath.Base(f), i+1, l)
			}
		}
	}
	g := readDoc(t, "docs/glossary.md")
	for _, want := range []string{"**Guest agent**", "**AI agent**", "**Debian machine**", "**vsock**"} {
		if !strings.Contains(g, want) {
			t.Errorf("docs/glossary.md does not define %s", want)
		}
	}
	if !strings.Contains(readDoc(t, "docs/README.md"), "(glossary.md)") {
		t.Error("docs/README.md does not link the glossary")
	}
}

// The docs describe the product, not the change that last touched a page.
func TestDocsDoNotTalkAboutChanges(t *testing.T) {
	for _, f := range docFiles(t) {
		b, _ := os.ReadFile(f)
		s := strings.ToLower(string(b))
		for _, bad := range []string{"this change", "by this change", "/retained/"} {
			if strings.Contains(s, bad) {
				t.Errorf("%s contains %q", filepath.Base(f), bad)
			}
		}
	}
}

// Quarantined is a card that could not be reset; "reserved" is only the boot
// setting made by `scuro gpu reserve`. Neither word may mean the other thing.
func TestGPUWordsKeepOneMeaning(t *testing.T) {
	for _, f := range []string{"docs/cli.md", "docs/dashboard.md", "docs/gpu.md"} {
		s := readDoc(t, f)
		if regexp.MustCompile(`(?i)(is|or|Reserved \(a VM ended|kept it) reserved\b`).MatchString(s) ||
			strings.Contains(s, "Reserved (a VM ended") {
			t.Errorf("%s uses \"reserved\" for a card that could not be reset; the word is Quarantined", f)
		}
	}
	if !strings.Contains(readDoc(t, "docs/cli.md"), "free, held, dirty, quarantined, host") {
		t.Error("docs/cli.md must list the card states free, held, dirty, quarantined, host")
	}
}

// The README must not lead with a release that is not published.
func TestReadmeQuickStartMatchesReleaseState(t *testing.T) {
	r := readDoc(t, "README.md")
	i := strings.Index(r, "## Quick start")
	j := strings.Index(r, "## Documentation")
	if i < 0 || j < i {
		t.Fatal("README quick start not found")
	}
	q := r[i:j]
	if strings.Contains(readDoc(t, "docs/kernel.md"), "no configured official") {
		if !strings.Contains(q, "No signed release is published yet") {
			t.Error("README quick start offers a prebuilt release although docs/kernel.md says none is published")
		}
		if strings.Index(q, "getting-started.md") > strings.Index(q, "prebuilt CPU archive") {
			t.Error("README quick start must lead with the source path until a release exists")
		}
	}
}

// A stopped VM's saved policy is replaced whole; the policy page says so.
func TestPolicyPageDescribesStoppedApply(t *testing.T) {
	_, stopped, ok := strings.Cut(readDoc(t, "docs/policy.md"), "## Change a stopped VM's settings")
	stopped, _, _ = strings.Cut(stopped, "\n## ")
	if !ok || !strings.Contains(stopped, "`scuro policy apply` replaces its saved policy as a whole") {
		t.Error("docs/policy.md does not describe apply on a stopped VM")
	}
	if !strings.Contains(stopped, "`scuro vault upgrade NAME`") {
		t.Error("docs/policy.md does not explain sealed-vault updates after stopped apply")
	}
}

// Secret types are written general, api_key and login everywhere a person types them.
func TestSecretTypeNamesInDocs(t *testing.T) {
	for _, f := range []string{"docs/policy.md", "docs/secrets.md"} {
		s := readDoc(t, f)
		for _, bad := range []string{`"type": "opaque"`, `"type": "username_password"`, `type: "opaque"`, `type: "username_password"`} {
			if strings.Contains(s, bad) {
				t.Errorf("%s shows the stored identifier %s; write general, api_key or login", f, bad)
			}
		}
	}
}
