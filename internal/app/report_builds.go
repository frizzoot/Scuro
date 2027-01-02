package app

import (
	"fmt"
	"strings"

	"scuro/internal/buildinfo"
	"scuro/internal/buildinspect"
	"scuro/internal/helperipc"
)

func installedBuild(name string) (buildinfo.Identity, error) {
	switch name {
	case "scuro", "scuro-helper", "scuro-agent":
		return buildinspect.Inspect(helperipc.HostProgram(name))
	}
	return buildinfo.Identity{}, fmt.Errorf("unknown installed component")
}

func ReadBuilds(r *ReportData, d ReportDeps) {
	inspect := d.Installed
	if inspect == nil {
		inspect = installedBuild
	}
	installed := map[string]*buildinfo.Identity{}
	for _, name := range []string{"scuro", "scuro-helper", "scuro-agent"} {
		if i, err := inspect(name); err == nil && i.Validate() == nil {
			installed[name] = &i
		}
	}
	current := buildinfo.Current()
	r.Builds = []buildinfo.Component{
		{Component: "command_line", Running: &current, Installed: installed["scuro"]},
		{Component: "daemon_router", Installed: installed["scuro"]},
		{Component: "helper", Installed: installed["scuro-helper"]},
		{Component: "host_agent", Installed: installed["scuro-agent"], Status: "installed_only", Note: "Host copy. Image builds use the agent of their checkout. Existing images keep their agent"},
	}
	if installed["scuro-agent"] == nil {
		r.Builds[3].Status, r.Builds[3].Note = buildinfo.Unknown, "Cannot find the scuro-agent program on this host"
	}
	resp, err := d.Be(helperipc.Request{Op: helperipc.OpBuildInfo})
	if err == nil && resp != nil && resp.Error == "" {
		for _, c := range resp.Builds {
			for i := 1; i <= 2; i++ {
				if c.Component == r.Builds[i].Component && c.Running != nil && c.Running.Validate() == nil {
					r.Builds[i].Running = c.Running
				}
			}
		}
	}
	for i := 0; i < 3; i++ {
		c := &r.Builds[i]
		c.Compare()
		switch c.Status {
		case "different":
			c.Note = "The running program is not the installed one. Restart the Scuro services when no VM is running"
		case buildinfo.Unknown:
			c.Note = "The build of this program is unknown. Build and install all Scuro programs together"
		}
		if c.Installed != nil && c.Installed.Version == buildinfo.Unknown || c.Running != nil && c.Running.Version == buildinfo.Unknown {
			c.Note = strings.TrimSpace(c.Note + " The source of this build is unknown. Use make build")
		}
		if i > 0 && c.Running != nil {
			if same, known := buildinfo.SameSource(current, *c.Running); known && !same {
				c.SourceDiffers = true
				c.Note = strings.TrimSpace(c.Note + " Different source or toolchain from the command-line tool")
			}
		}
	}
	for _, v := range r.VMs {
		c := buildinfo.Component{Component: "guest_agent", VM: v.Name, Status: buildinfo.Unknown}
		switch {
		case v.NoAgent:
			c.Status, c.Note = "not_applicable", "This image has no Scuro agent"
		case State(v) == helperipc.StateStopped:
			c.Status, c.Note = "stopped", "The VM is stopped, so its guest agent reports nothing"
		case State(v) == helperipc.StatePaused:
			c.Status, c.Note = "paused", "Unknown while the VM is paused"
		case v.Stats != nil && v.Stats.AgentBuild != nil && v.Stats.AgentBuild.Validate() == nil:
			c.Running, c.Status, c.Note = v.Stats.AgentBuild, "reported", "The VM reported this build. Attestation did not verify it"
			if agent := installed["scuro-agent"]; agent != nil {
				if same, known := buildinfo.SameSource(*agent, *c.Running); known && !same {
					c.SourceDiffers = true
					c.Note += ". Differs from the host agent binary"
				}
			}
		default:
			c.Note = "The guest agent did not report its build, or this user may not see it"
		}
		r.Builds = append(r.Builds, c)
	}
}

func IdentityLabel(i *buildinfo.Identity) string {
	if i == nil {
		return "Unknown"
	}
	if i.Validate() != nil || i.Version == buildinfo.Unknown && i.Revision == buildinfo.Unknown {
		return "Unknown"
	}
	text := i.Version
	if i.Revision != buildinfo.Unknown {
		text += " @" + i.Revision[:8]
	}
	if i.SourceState == "modified" {
		text += " (local changes)"
	}
	return text + " / " + i.GoVersion
}

func BuildNotice(r *ReportData) string {
	for _, c := range r.Builds {
		if c.Status == "different" || c.SourceDiffers {
			return "Builds differ; scuro report shows installed and running versions"
		}
	}
	for _, c := range r.Builds {
		if c.Status == buildinfo.Unknown {
			return "Some build identities are unknown; see scuro report"
		}
	}
	if len(r.Builds) > 0 && r.Builds[0].Running != nil {
		return "Build: " + IdentityLabel(r.Builds[0].Running)
	}
	return "Build unknown"
}
