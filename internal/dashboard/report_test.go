package dashboard

import (
	"errors"
	"time"

	"scuro/internal/app"
	"scuro/internal/buildinfo"
	"scuro/internal/firewall"
	"scuro/internal/helperipc"
)

func reportTestDeps() app.ReportDeps {
	now := time.Unix(1794572400, 0)
	be := func(r helperipc.Request) (*helperipc.Response, error) {
		switch r.Op {
		case helperipc.OpList:
			return &helperipc.Response{VMs: []helperipc.VMInfo{
				{Name: "web", Image: "base", State: helperipc.StateRunning, Health: helperipc.HealthOK, Started: now.Unix() - 3700, Owner: "agent",
					ChannelKeyExchange: "X25519MLKEM768"},
				{Name: "db", Image: "base", State: helperipc.StateStopped, Owner: "agent"},
			}}, nil
		case helperipc.OpImages:
			return &helperipc.Response{Images: []helperipc.ImageInfo{
				{Name: "base", Tier: "standard", Release: 3, Bytes: 500 << 20},
				{Name: "old", Error: "signature does not verify"},
			}}, nil
		case helperipc.OpVaults:
			return &helperipc.Response{Vaults: []helperipc.VaultInfo{{Name: "db", MiB: 2048, Mode: helperipc.VaultSealed}}}, nil
		case helperipc.OpDisks:
			return &helperipc.Response{}, nil
		case helperipc.OpGPUs:
			return &helperipc.Response{Cards: []helperipc.GPUCard{{Addr: "0000:01:00.0", ID: "10de:2484", State: helperipc.CardHost}}}, nil
		case helperipc.OpLimits:
			return &helperipc.Response{Limits: &helperipc.HostLimits{}}, nil
		case helperipc.OpNetwork:
			return &helperipc.Response{Net: []helperipc.VMNet{
				{Name: "web", Running: true, Routes: []helperipc.NetRoute{{To: "db", Port: 5432}}, HostPorts: []int{8080}},
				{Name: "db", Listen: []helperipc.NetListen{{Port: 5432, From: []string{"web"}}}},
			}}, nil
		case helperipc.OpSecretListTyped:
			s := helperipc.TypedSecretInfo{}
			s.Name, s.Sealed, s.Set, s.UsedBy = "api-key", true, now.Unix(), []string{"web"}
			return &helperipc.Response{TypedSecrets: []helperipc.TypedSecretInfo{s}}, nil
		}
		return nil, errors.New("unexpected request " + r.Op)
	}
	return app.ReportDeps{
		Be:        be,
		Installed: func(string) (buildinfo.Identity, error) { return buildinfo.Identity{}, errors.New("not installed") },
		Forwards: func() ([]app.ForwardRow, error) {
			return []app.ForwardRow{{Name: "web", Port: "80", State: "active/running", Listen: "127.0.0.1:8080", Key: "/secret/path.key"}}, nil
		},
		Firewall: func() (*firewall.Settings, error) { return &firewall.Settings{HostPorts: []int{8080}}, nil },
		Policies: func() ([]app.PolFile, []string) {
			return []app.PolFile{{Dir: "~/.config/scuro/policies", File: "bad.json", Problems: []string{"x"}}}, nil
		},
		Now: func() time.Time { return now },
	}
}
