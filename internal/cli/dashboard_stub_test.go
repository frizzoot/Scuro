package cli

import (
	"fmt"
	"io"
)

// The dashboard package imports this one, so these tests run with a stand-in
// for it. The dashboard's own tests cover its screens and its help text.
func init() {
	RunDashboard = func(args []string, stdout, stderr io.Writer) int {
		fmt.Fprint(stderr, usageOf("dashboard"))
		return 0
	}
}
