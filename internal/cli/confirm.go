package cli

import (
	"bufio"
	"io"
	"os"
	"strings"

	"scuro/internal/app"
	"scuro/internal/imagesig"
	"scuro/internal/term"
	"scuro/internal/textsafe"
)

// canPrompt reports whether both ends are terminals, so a question can be
// asked and answered.
func canPrompt(stdout io.Writer) bool {
	return term.IsTTY(stdout) && term.IsTTY(os.Stdin)
}

// yesNoSuffix ends every yes/no question; the default answer is no.
const yesNoSuffix = " [y/N]: "

// confirmYes writes the question with yesNoSuffix and reports whether the
// answer was y or yes. Anything else, including end of input, is no. A
// question can name a path or another value from outside, so it is written
// on one line with every control character replaced.
func confirmYes(stdin io.Reader, stdout io.Writer, question string) bool {
	io.WriteString(stdout, textsafe.Line(question)+yesNoSuffix)
	ans, _ := bufio.NewReader(stdin).ReadString('\n')
	a := strings.ToLower(strings.TrimSpace(ans))
	return a == "y" || a == "yes"
}

// signDisk picks the next release for an image and returns its signed
// manifest text and signature. prevRelease is 0 for a new image.
func signDisk(priv *imagesig.PrivateKey, name string, prevRelease, size uint64, sum, firmware, bus, agent string) (release uint64, text, sig []byte, err error) {
	release, err = nextRelease(name, prevRelease, app.DefaultImagesDir, defaultMinReleaseDir)
	if err != nil {
		return 0, nil, nil, err
	}
	text, err = diskManifestText(release, size, sum, firmware, bus, agent)
	if err != nil {
		return 0, nil, nil, err
	}
	return release, text, imagesig.Sign(priv, name, text), nil
}

// confirmChange asks the question of a removal before it runs: the same text
// the dashboard asks. -y answers it. Without a terminal and without -y it
// refuses, so a script or an AI agent cannot remove something by accident. It
// returns whether to go on, and the exit code when not.
func confirmChange(stdin io.Reader, stdout, stderr io.Writer, yes bool, what, question string) (bool, int) {
	return confirmAction(stdin, stdout, stderr, yes, "This removes "+what+" permanently. Run it in a terminal to confirm, or add -y", "Nothing was removed", question)
}

// confirmAction is the question behind confirmChange for any change. refusal is the
// error without a terminal, and declined is what is said when the answer is no.
func confirmAction(stdin io.Reader, stdout, stderr io.Writer, yes bool, refusal, declined, question string) (bool, int) {
	if yes {
		return true, 0
	}
	if !canPrompt(stdout) {
		term.UIErr(stderr, refusal)
		return false, 2
	}
	if !confirmYes(stdin, stdout, question) {
		term.UINote(stdout, "%s", declined)
		return false, 0
	}
	return true, 0
}

// takeYes removes -y from args and reports whether it was there. Like every
// other option, it may be spelled with one dash or two.
func takeYes(args []string) ([]string, bool) {
	var rest []string
	yes := false
	for _, a := range args {
		if a == "-y" || a == "-yes" || a == "--y" || a == "--yes" {
			yes = true
			continue
		}
		rest = append(rest, a)
	}
	return rest, yes
}
