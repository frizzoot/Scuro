//go:build linux

package guestinstall

import "os"

// Where things go. Everything is a new file: nothing the OS ships is edited.
const (
	binPath      = "opt/scuro/scuro-agent"
	manifestPath = "opt/scuro/install.json"
	confPath     = "etc/scuro/agent.conf"
	modulesPath  = "etc/modules-load.d/scuro.conf"
	relabelPath  = ".autorelabel"
	// agentRunPath is where the installed files refer to the binary.
	agentRunPath = "/" + binPath
)

type file struct {
	name string
	mode os.FileMode
	data string
}

type link struct{ target, name string }

// plan is everything an install creates for one init system.
type plan struct {
	files []file
	links []link
	notes []string
}

const systemdUnit = `[Unit]
Description=Scuro guest agent
Documentation=https://github.com/frizzoot/scuro
After=local-fs.target systemd-modules-load.service

[Service]
Type=simple
ExecStart=` + agentRunPath + ` run
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictNamespaces=yes
RestrictAddressFamilies=AF_VSOCK AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=CAP_SYS_BOOT

[Install]
WantedBy=multi-user.target
`

const openrcScript = `#!/sbin/openrc-run
description="Scuro guest agent"
command="` + agentRunPath + `"
command_args="run"
command_background=true
pidfile="/run/scuro-agent.pid"

depend() {
	need localmount
}
`

const runitScript = `#!/bin/sh
exec ` + agentRunPath + ` run -wait 2>&1
`

const sysvScript = `#!/bin/sh
### BEGIN INIT INFO
# Provides:          scuro-agent
# Required-Start:    $local_fs
# Required-Stop:     $local_fs
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: Scuro guest agent
### END INIT INFO
PIDFILE=/run/scuro-agent.pid
case "$1" in
start)
	` + agentRunPath + ` run -wait </dev/null >/dev/console 2>&1 &
	echo $! > "$PIDFILE"
	;;
stop)
	[ -f "$PIDFILE" ] && kill "$(cat "$PIDFILE")" 2>/dev/null
	rm -f "$PIDFILE"
	;;
status)
	[ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null
	;;
restart)
	"$0" stop; "$0" start
	;;
*)
	echo "Usage: $0 start|stop|status|restart" >&2
	exit 2
	;;
esac
`

const modulesConf = `# Scuro: lets the guest agent reach the host over vsock and read its settings.
qemu_fw_cfg
vmw_vsock_virtio_transport
`

// planFor lists the files an install creates. have reports which of the
// optional directories exist in the target.
func planFor(init Init, have func(dir string) bool, conf string) plan {
	var p plan
	if conf != "" {
		p.files = append(p.files, file{confPath, 0o644, conf})
	}
	switch init {
	case Systemd:
		p.files = append(p.files,
			file{"etc/systemd/system/scuro-agent.service", 0o644, systemdUnit},
			file{modulesPath, 0o644, modulesConf})
		p.links = append(p.links, link{"../scuro-agent.service", "etc/systemd/system/multi-user.target.wants/scuro-agent.service"})
	case OpenRC:
		p.files = append(p.files,
			file{"etc/init.d/scuro-agent", 0o755, openrcScript},
			file{modulesPath, 0o644, modulesConf})
		p.links = append(p.links, link{"/etc/init.d/scuro-agent", "etc/runlevels/default/scuro-agent"})
	case Runit:
		p.files = append(p.files, file{"etc/sv/scuro-agent/run", 0o755, runitScript})
		if have("etc/runit/runsvdir/default") {
			p.links = append(p.links, link{"/etc/sv/scuro-agent", "etc/runit/runsvdir/default/scuro-agent"})
		} else {
			p.notes = append(p.notes, "link /etc/sv/scuro-agent into your runit service directory to start it")
		}
	case SysV:
		p.files = append(p.files, file{"etc/init.d/scuro-agent", 0o755, sysvScript})
		for _, l := range []string{"2", "3", "4", "5"} {
			if have("etc/rc" + l + ".d") {
				p.links = append(p.links, link{"../init.d/scuro-agent", "etc/rc" + l + ".d/S95scuro-agent"})
			}
		}
		for _, l := range []string{"0", "1", "6"} {
			if have("etc/rc" + l + ".d") {
				p.links = append(p.links, link{"../init.d/scuro-agent", "etc/rc" + l + ".d/K05scuro-agent"})
			}
		}
	default:
		p.notes = append(p.notes, "no known service manager: start `"+agentRunPath+" run` at boot yourself")
	}
	return p
}
