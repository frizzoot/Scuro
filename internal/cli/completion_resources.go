package cli

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"scuro/internal/app"
	"scuro/internal/daemon"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
)

// specNames are the directories with an image recipe in root.
func specNames(root string) []string {
	var names []string
	specs, _ := filepath.Glob(filepath.Join(root, "images", "*", "spec.json"))
	for _, s := range specs {
		if name := filepath.Base(filepath.Dir(s)); helperipc.ValidImageName(name) {
			names = append(names, name)
		}
	}
	return names
}

func completionResources(kind string, state completionState) []string {
	var req helperipc.Request
	switch kind {
	case "project":
		rows, _ := app.ProjectIndex()
		var names []string
		for _, p := range rows {
			names = append(names, p.Name)
		}
		return names
	case "policy":
		return completionJSONNames(app.PolicyDirs())
	case "build-spec":
		root, err := findSourceRoot(state.options["root"])
		if err != nil {
			if state.options["root"] != "" {
				return nil
			}
			root = packageDir // for a preview
		}
		return specNames(root)
	case "volume":
		var names []string
		for _, name := range volumeNames(helperipc.DefaultVolumesDir) {
			if policy.ValidName(name) {
				names = append(names, name)
			}
		}
		return names
	case "forward-name", "forward-port":
		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		defer cancel()
		rows, err := app.ListForwardUnits(ctx)
		if err != nil {
			return nil
		}
		var names []string
		for _, row := range rows {
			if kind == "forward-name" && helperipc.ValidImageName(row.Name) && !strings.HasPrefix(row.Name, "-") {
				names = append(names, row.Name)
			}
			if kind == "forward-port" && len(state.positionals) != 0 && row.Name == state.positionals[0] {
				if p, err := strconv.Atoi(row.Port); err == nil && 0 < p && p <= 65535 {
					names = append(names, strconv.Itoa(p))
				}
			}
		}
		return names
	case "peer-name":
		peers, err := app.LoadPeers()
		if err != nil {
			return nil
		}
		var names []string
		for _, p := range peers {
			if helperipc.ValidImageName(p.Name) && !strings.HasPrefix(p.Name, "-") {
				names = append(names, p.Name)
			}
		}
		return names
	case "vm", "running", "paused", "live", "stopped", "agent-vm", "console-vm", "ssh-vm", "port":
		req.Op, req.All = helperipc.OpList, kind == "vm" || kind == "stopped"
	case "image", "imported-image":
		req.Op = helperipc.OpImages
	case "vault", "idle-vault":
		req.Op = helperipc.OpVaults
	case "idle-disk":
		req.Op = helperipc.OpDisks
	case "gpu-address":
		req.Op = helperipc.OpGPUs
	case "secret":
		req.Op = helperipc.OpSecretListTyped
	default:
		return nil
	}

	resp, err := daemon.CallTimeout(app.DaemonSocket, req, 250*time.Millisecond)
	if err != nil || resp.Error != "" {
		return nil
	}
	return completionResponse(kind, state, resp)
}

func completionJSONNames(dirs []string) []string {
	var names []string
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.Name() == app.ProjectFile {
				if data, err := app.ReadPolicyFile(filepath.Join(dir, entry.Name())); err == nil && app.IsProject(data) {
					continue
				}
			}
			name, ok := strings.CutSuffix(entry.Name(), ".json")
			if ok && !entry.IsDir() && helperipc.ValidImageName(name) && !strings.HasPrefix(name, "-") {
				names = append(names, name)
			}
		}
	}
	return names
}

func completionResponse(kind string, state completionState, resp *helperipc.Response) []string {
	var names []string
	add := func(name string) {
		if helperipc.ValidImageName(name) && !strings.HasPrefix(name, "-") {
			names = append(names, name)
		}
	}
	switch kind {
	case "image", "imported-image":
		for _, im := range resp.Images {
			if kind == "image" || im.Boot == "disk" {
				add(im.Name)
			}
		}
	case "vault", "idle-vault":
		for _, v := range resp.Vaults {
			if kind == "vault" || !v.InUse {
				add(v.Name)
			}
		}
	case "idle-disk":
		for _, d := range resp.Disks {
			if !d.InUse {
				add(d.Name)
			}
		}
	case "gpu-address":
		for _, c := range resp.Cards {
			if policy.ValidPCIAddr(c.Addr) && c.State != helperipc.CardUnsupported {
				names = append(names, c.Addr)
			}
		}
	case "secret":
		for _, s := range resp.TypedSecrets {
			add(s.Name)
		}
	default:
		for _, v := range resp.VMs {
			running := v.State == helperipc.StateRunning || v.State == ""
			paused := v.State == helperipc.StatePaused
			switch {
			case kind == "port" && running && len(state.positionals) > 0 && v.Name == state.positionals[0]:
				for _, port := range v.HostPorts {
					if port > 0 && port <= 65535 {
						names = append(names, strconv.Itoa(port))
					}
				}
			case kind == "vm",
				kind == "running" && running,
				kind == "stopped" && v.State == helperipc.StateStopped,
				kind == "paused" && paused,
				kind == "live" && (running || paused),
				kind == "agent-vm" && running && !v.NoAgent,
				kind == "ssh-vm" && running && len(v.HostPorts) != 0,
				kind == "console-vm" && running && v.Console:
				add(v.Name)
			}
		}
	}
	return names
}
