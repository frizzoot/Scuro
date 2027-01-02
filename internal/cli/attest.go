package cli

import (
	"fmt"
	"io"
	"strings"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/term"
	"scuro/internal/tpm"
)

var attestUsage = usageOf("attest")

var signedBoot = app.SignedBoot // tests replace it

// attestResult is what the check found, in parts that prove different things.
type attestResult struct {
	Quote attestQuote `json:"quote"`
	Image attestImage `json:"image"`
	Host  attestHost  `json:"host"`
}

// attestQuote is the record of the boot, signed by the virtual TPM.
type attestQuote struct {
	Instance string      `json:"instance"`
	Verified bool        `json:"verified"` // signed, fresh and in the right order
	Problems []string    `json:"problems"`
	Index    int         `json:"pcr_index"`
	PCR      string      `json:"pcr"`
	Events   []tpm.Event `json:"events"`
}

// attestImage compares that record with the signed image and kernel. It is a
// comparison of its own: a record that is not verified can match too, and then
// proves nothing.
type attestImage struct {
	Result   string   `json:"result"`
	Problems []string `json:"problems"`
	Name     string   `json:"name"`
	Manifest string   `json:"manifest"`
	// Kernel is the kind that boot.kernel in the policy selects, "" for the
	// kernel of the image.
	Kernel       string `json:"kernel"`
	KernelSHA256 string `json:"kernel_sha256"`
}

// attestHost is what the host says now. The TPM did not sign it.
type attestHost struct {
	Policy      string `json:"policy"`
	KeyExchange string `json:"key_exchange"`
}

// attestImage.Result values.
const (
	imageMatched = "matched"
	imageFailed  = "failed"
	imageSkipped = "skipped" // -quote-only, or the TPM did not sign the record
)

func checkAttestation(a *helperipc.Attestation, quoteOnly bool) attestResult {
	r := attestResult{
		Quote: attestQuote{Instance: a.Instance, Problems: []string{}, Index: tpm.PCR, PCR: a.PCR, Events: a.Events},
		Image: attestImage{Result: imageSkipped, Problems: []string{}, Name: a.Image, Manifest: a.Manifest, Kernel: a.KernelKind, KernelSHA256: a.KernelSHA256},
		Host:  attestHost{Policy: a.Policy, KeyExchange: a.ChannelKeyExchange},
	}
	if r.Quote.Events == nil {
		r.Quote.Events = []tpm.Event{}
	}
	if !a.Verified {
		r.Quote.Problems = append(r.Quote.Problems, a.Problem)
		return r
	}
	r.Quote.Problems = append(r.Quote.Problems, app.CheckEventOrder(a.Events)...)
	r.Quote.Verified = len(r.Quote.Problems) == 0
	if quoteOnly {
		return r
	}
	r.Image.Result = imageMatched
	if p := app.ImageProblems(a, signedBoot); len(p) > 0 {
		r.Image.Result, r.Image.Problems = imageFailed, p
	}
	return r
}

func (r attestResult) status() int {
	if r.Quote.Verified && r.Image.Result != imageFailed {
		return 0
	}
	return 1
}

func attestCmd(args []string, stdout, stderr io.Writer) int {
	quoteOnly, asJSON := false, false
	for len(args) > 1 {
		switch args[0] {
		case "-quote-only":
			quoteOnly = true
		case "-json", "--json":
			asJSON = true
		default:
			fmt.Fprint(stderr, attestUsage)
			return 2
		}
		args = args[1:]
	}
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		fmt.Fprint(stderr, attestUsage)
		return 2
	}
	name := args[0]
	resp, err := app.DaemonCall(helperipc.Request{Op: helperipc.OpAttest, Name: name})
	if err != nil {
		app.DaemonUnreachable(stderr, err)
		return 1
	}
	if resp.Error != "" {
		term.UIErr(stderr, resp.Error, "measured boot needs swtpm on the host, the secure channel, and an image built with this version")
		return 1
	}
	a := resp.Attest
	if a == nil {
		term.UIErr(stderr, "The daemon sent no result")
		return 1
	}
	r := checkAttestation(a, quoteOnly)
	if asJSON {
		if rc := writeJSONObject(stdout, stderr, map[string]any{"name": name, "quote": r.Quote, "image": r.Image, "host": r.Host}); rc != 0 {
			return rc
		}
		return r.status()
	}
	writeAttestation(stdout, stderr, name, a, r)
	return r.status()
}

func writeAttestation(stdout, stderr io.Writer, name string, a *helperipc.Attestation, r attestResult) {
	fmt.Fprintf(stdout, "Measurements of %s in TPM PCR %d\n", name, tpm.PCR)
	rows := make([][2]string, 0, len(a.Events)+1)
	for _, e := range a.Events {
		rows = append(rows, [2]string{e.Name, e.Value})
	}
	if a.Policy != "" {
		rows = append(rows, [2]string{"policy", a.Policy})
	}
	term.UIRows(stdout, rows...)
	if a.Policy != "" {
		term.UINote(stdout, "The policy row is the rule set that the router holds now. It is not part of the quote")
	}
	if !r.Quote.Verified {
		for _, p := range r.Quote.Problems {
			term.UIErr(stderr, "Attestation failed: "+p, "Do not trust this VM. Stop it and read its console log: scuro logs "+name)
		}
		for _, p := range r.Image.Problems {
			term.UIErr(stderr, p)
		}
		return
	}
	group := a.ChannelKeyExchange
	if group == "" {
		group = "unknown"
	}
	term.UIOK(stdout, "Verified the TPM quote of %s", name)
	term.UIRows(stdout, [2]string{"Quote", "Fresh"}, [2]string{"Signed by", "TPM key of " + name},
		[2]string{"Signature", "ECDSA P-256"}, [2]string{"Measurements", "Match"}, [2]string{"Key exchange", group})

	switch {
	case r.Image.Result == imageSkipped:
		term.UIWarn(stderr, "The image comparison was skipped. The TPM record was verified, but not that the VM started a signed image")
	case r.Image.Result == imageFailed:
		for _, p := range r.Image.Problems {
			term.UIErr(stderr, p)
		}
	case a.KernelKind != "":
		term.UIOK(stdout, "Verified the root filesystem against the signed image, and the kernel against the signed %s kernel", a.KernelKind)
	default:
		term.UIOK(stdout, "Verified the root filesystem and kernel against the signed image")
	}
}
