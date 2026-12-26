package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"scuro/internal/agent"
	"scuro/internal/helperipc"
	"scuro/internal/tpm"
)

func TestAttestResult(t *testing.T) {
	defer func(old func(*helperipc.Attestation) (string, string, error)) { signedBoot = old }(signedBoot)
	signedBoot = func(*helperipc.Attestation) (string, string, error) { return hexOf("6"), hexOf("b"), nil }
	cmdline := `dm-mod.create="root,,,ro,0 20480 verity 1 /dev/vda /dev/vda 4096 4096 2560 2561 sha256 ` + hexOf("6") + ` 00ff" scuro.kernel_sha256=` + hexOf("b")
	good := helperipc.Attestation{Instance: webInstance, Verified: true, Image: "debian", Manifest: "sha256:" + hexOf("a"),
		Events: []tpm.Event{{Name: agent.EventCmdline, Value: cmdline}, {Name: agent.EventStart, Value: "/bin/x"}}}

	late := good
	late.Events = append(slices.Clone(good.Events), tpm.Event{Name: "late"})
	early := good
	early.Events = good.Events[:1]
	wrong := late
	wrong.Manifest = ""
	stale := good
	stale.Verified, stale.Problem = false, "the quote is stale"
	unknown := good
	unknown.Manifest = ""
	alpha1 := good
	alpha1.Instance, alpha1.Image, alpha1.Manifest = "", "", ""
	gpu := good
	gpu.KernelKind = "gpu"

	for name, c := range map[string]struct {
		a             helperipc.Attestation
		quoteOnly     bool
		verified      bool
		image         string
		status        int
		says, notSays string
	}{
		"good":                              {good, false, true, imageMatched, 0, "and kernel against the signed image", "Error"},
		"a kernel of the host":              {gpu, false, true, imageMatched, 0, "against the signed gpu kernel", "Error"},
		"only the quote":                    {good, true, true, imageSkipped, 0, "comparison was skipped", "Error"},
		"an entry after the start":          {late, false, false, imageMatched, 1, "after the workload started", "Verified"},
		"the same, only the quote":          {late, true, false, imageSkipped, 1, "after the workload started", "Verified"},
		"no entry for the start":            {early, false, false, imageMatched, 1, "no workload-start entry", "Verified"},
		"a late entry and an unknown build": {wrong, false, false, imageFailed, 1, "ould not tell which image", "Verified"},
		"an old quote":                      {stale, false, false, imageSkipped, 1, "the quote is stale", "Verified"},
		"a build that is unknown":           {unknown, false, true, imageFailed, 1, "ould not tell which image", "against the signed"},
		"the services of alpha 1":           {alpha1, false, true, imageFailed, 1, "Scuro services are older", "against the signed"},
	} {
		r := checkAttestation(&c.a, c.quoteOnly)
		if r.Quote.Verified != c.verified || r.Image.Result != c.image || r.status() != c.status {
			t.Errorf("%s: %+v, status %d", name, r, r.status())
		}
		var out bytes.Buffer
		writeAttestation(&out, &out, "web", &c.a, r)
		if text := out.String(); !strings.Contains(text, c.says) || strings.Contains(text, c.notSays) || strings.Contains(text, "Match") != c.verified {
			t.Errorf("%s says:\n%s", name, text)
		}
	}

	signedBoot = func(*helperipc.Attestation) (string, string, error) { return "", "", errors.New("no signature") }
	if r := checkAttestation(&good, false); r.Image.Result != imageFailed || r.status() != 1 {
		t.Errorf("a comparison that cannot be made: %+v", r)
	}
}

// Both lists are never null, and the options can come in any order.
func TestAttestOptions(t *testing.T) {
	scriptedDaemonLists(t, func(req helperipc.Request) helperipc.Response {
		if req.Op != helperipc.OpAttest {
			return helperipc.Response{}
		}
		return helperipc.Response{Attest: &helperipc.Attestation{Problem: "no answer"}}
	}, true)
	for _, args := range [][]string{{"-json", "-quote-only", "web"}, {"-quote-only", "-json", "web"}, {"-json", "web"}} {
		var out bytes.Buffer
		rc := attestCmd(args, &out, io.Discard)
		var got struct {
			Quote struct{ Events, Problems []any }
			Image struct{ Problems []any }
		}
		if err := json.Unmarshal(out.Bytes(), &got); err != nil || rc != 1 || got.Quote.Events == nil || len(got.Quote.Problems) != 1 || got.Image.Problems == nil {
			t.Errorf("%v: status %d, %v\n%s", args, rc, err, &out)
		}
	}
	for _, args := range [][]string{{}, {"-json"}, {"-quote-only"}, {"web", "db"}, {"-other", "web"}, {"web", "-json"}} {
		if rc := attestCmd(args, io.Discard, io.Discard); rc != 2 {
			t.Errorf("%v: status %d", args, rc)
		}
	}
}

func TestImagePruneDryRun(t *testing.T) {
	images := exampleImages()
	scriptedDaemonLists(t, func(req helperipc.Request) helperipc.Response {
		if req.Op != helperipc.OpImages {
			t.Errorf("sent %s", req.Op)
		}
		return helperipc.Response{Images: images}
	}, true)
	prune := func(args ...string) (int, string) {
		var out bytes.Buffer
		rc := imagesManage(append([]string{"prune"}, args...), strings.NewReader("y\n"), &out, &out)
		return rc, out.String()
	}
	if rc, out := prune("-dry-run"); rc != 0 || out != "Remove 1 image:\n  broken: The signature is not valid\n" {
		t.Errorf("status %d:\n%s", rc, out)
	}
	for _, args := range [][]string{{"-json"}, {"-y", "-json"}, {"-dry-run", "-y"}, {"-dry-run", "debian"}} {
		if rc, _ := prune(args...); rc != 2 {
			t.Errorf("%v: status %d", args, rc)
		}
	}
	images = exampleImages()[:2]
	if rc, out := prune("-dry-run", "-json"); rc != 0 || !strings.Contains(out, `"images": []`) {
		t.Errorf("nothing to remove: status %d:\n%s", rc, out)
	}
	if rc, out := prune("-dry-run"); rc != 0 || !strings.Contains(out, "nothing to remove") {
		t.Errorf("nothing to remove: status %d:\n%s", rc, out)
	}
	// No image can start: the keys are the problem, not the images.
	images = exampleImages()[2:]
	for _, args := range [][]string{{"-dry-run"}, {"-dry-run", "-json"}} {
		if rc, out := prune(args...); rc != 1 || !strings.Contains(out, "signing keys") {
			t.Errorf("%v with no usable image: status %d:\n%s", args, rc, out)
		}
	}
}
