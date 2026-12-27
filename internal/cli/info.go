package cli

import (
	"fmt"
	"io"
	"strings"
	"time"

	"scuro/internal/app"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/term"
)

var infoUsage = usageOf("info")

// infoCmd shows what one VM's policy allows and what the router recently
// refused for it. The refusals are the only place a person, or an agent
// working for one, can learn why a workload could not reach something: the
// workload itself is told nothing. They are the router's short memory (the
// last twenty, gone when the daemon restarts), not a log.
func infoCmd(args []string, stdout, stderr io.Writer) int {
	rest, asJSON := jsonFlag(args)
	if len(rest) != 1 || strings.HasPrefix(rest[0], "-") {
		fmt.Fprint(stderr, infoUsage)
		return 2
	}
	name := vmName(rest[0])
	resp, ok := lifecycleCall(helperipc.Request{Op: helperipc.OpInfo, Name: name}, stderr)
	if !ok {
		return 1
	}
	if resp.Info == nil {
		term.UIErr(stderr, "The daemon sent no details for "+name)
		return 1
	}
	if asJSON {
		return writeJSONObject(stdout, stderr, map[string]any{"name": name, "info": resp.Info})
	}
	d := resp.Info
	state := "Saved policy"
	if d.Live {
		state = "Running"
	}
	label := d.Label
	if label == "" {
		label = name
	}
	fmt.Fprintf(stdout, "%s (%s)\n", term.Clean(label), strings.ToLower(state))
	row := func(label string, lines ...string) {
		if len(lines) == 0 {
			lines = []string{"None"}
		}
		for i, l := range lines {
			if i > 0 {
				label = ""
			}
			fmt.Fprintf(stdout, "  %-11s%s\n", label, l)
		}
	}
	if label != name {
		row("Label", term.Clean(label))
	}
	row("Hostname", name)
	row("Address", name+".scuro")
	res := fmt.Sprintf("%d %s, %d MiB memory", d.VCPUs, term.Plural(d.VCPUs, "core", "cores"), d.MemoryMiB)
	if d.ScratchMiB > 0 {
		res += fmt.Sprintf(", %d MiB scratch", d.ScratchMiB)
	}
	row("Resources", res)
	if d.Live {
		row("Live hash", app.Dash(d.PolicyHash))
	}
	row("Saved hash", app.Dash(d.SavedPolicyHash))
	if len(d.SavedChanges) > 0 {
		row("Next boot", d.SavedChanges...)
	}
	if x := d.LastStream; x != nil {
		row("Last open", term.Clean(x.Kind+" "+x.Dest+" "+x.Reason))
	}
	internet := d.Egress
	if d.FullInternet {
		internet = append([]string{policy.FullInternetNote}, internet...)
	}
	row("Internet", internet...)
	row("Calls", d.Routes...)
	serves := append([]string(nil), d.Listen...)
	if d.HostExec {
		serves = append(serves, app.HostExecServes)
	}
	row("Serves", serves...)
	row("Secrets", d.Secrets...)
	var refused []string
	for _, x := range d.Denied {
		refused = append(refused, fmt.Sprintf("%s  %s  %s", time.Unix(x.At, 0).Format("15:04:05"), term.Clean(x.Dest), term.Clean(strings.TrimSpace(x.Kind+" "+x.Code+" "+x.Reason))))
	}
	if len(refused) == 0 {
		refused = []string{"None recently"}
	}
	row("Refused", refused...)
	return 0
}
