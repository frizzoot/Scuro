package agent

import (
	"fmt"
	"os"
)

// Logf writes to the console, which the host captures to a file.
func Logf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "scuro-agent: "+format+"\n", a...)
}
