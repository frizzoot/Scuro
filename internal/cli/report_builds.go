package cli

import (
	"scuro/internal/app"
	"scuro/internal/buildinfo"
	"scuro/internal/term"
)

func componentLabel(c buildinfo.Component) string {
	switch c.Component {
	case "command_line":
		return "Command-line tool"
	case "daemon_router":
		return "Service and router"
	case "helper":
		return "Privileged helper"
	case "host_agent":
		return "Host agent binary"
	case "guest_agent":
		return "Guest: " + c.VM
	}
	return c.Component
}

func buildTable(r *app.ReportData, detail bool) *term.Table {
	t := term.NewTable("COMPONENT", "STATUS", "RUNNING", "INSTALLED")
	for _, c := range r.Builds {
		if !detail && c.VM != "" {
			continue
		}
		status := map[string]string{"matching": "Matches", "different": "Different", "unknown": "Unknown", "installed_only": "On disk", "reported": "Guest reported", "not_applicable": "No agent", "paused": "Paused", "stopped": "Stopped"}[c.Status]
		t.Add(componentLabel(c), status, app.IdentityLabel(c.Running), app.IdentityLabel(c.Installed))
	}
	return t
}
