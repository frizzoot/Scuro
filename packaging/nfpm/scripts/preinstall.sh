#!/bin/sh
# Refuse to replace a live Scuro install unless its VM inventory is idle.
set -eu
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
SCURO=/usr/bin/scuro
SOURCE_SCURO=/usr/local/bin/scuro
SYSTEMD_DIR=/run/systemd/system
SOCKET=/run/scuro/daemon.sock
GATE=/run/scuro-upgrade-package
SOURCE_GATE=/run/scuro-upgrade-source
UNFINISHED=/var/lib/scuro/install-unfinished

fail() { printf 'scuro: %s\n' "$*" >&2; exit 1; }

if [ -e "$SOURCE_SCURO" ] || [ -L "$SOURCE_SCURO" ] ||
   [ -f /etc/systemd/system/scuro.service ] || [ -f /etc/systemd/system/scuro-helper.service ]; then
  fail "A source install still provides Scuro programs or units. See docs/getting-started.md for switching installers without deleting your data."
fi
[ -d "$SYSTEMD_DIR" ] || exit 0  # offline install in a chroot or container
command -v systemctl >/dev/null || fail "Cannot inspect live Scuro services: systemctl is unavailable."

# The services do not start without the memory limits of the kernel, which Raspberry Pi OS
# turns off. Say so before the package changes the host.
CONTROLLERS=/sys/fs/cgroup/cgroup.controllers
if [ -f "$CONTROLLERS" ] && ! grep -qw memory "$CONTROLLERS"; then
  fail "The kernel does not limit the memory of programs, which Scuro needs for each VM. Add cgroup_enable=memory to the kernel command line, reboot the host, then install again. On a Raspberry Pi, it goes at the end of the only line of /boot/firmware/cmdline.txt"
fi

live=0
for unit in scuro.service scuro-helper.service; do
  state=$(systemctl show "$unit" -p ActiveState --value) ||
    fail "Cannot check $unit. Inspect: systemctl status scuro scuro-helper"
  case "$state" in
    inactive|failed) ;;
    *) live=1 ;;
  esac
done
new_gate=0
if [ ! -d "$GATE" ]; then
  mkdir -m 0755 "$GATE" || fail "Could not acquire the Scuro upgrade guard"
  new_gate=1
fi
release_failed_gate() {
  if [ "$1" -ne 0 ] && [ "$new_gate" -eq 1 ]; then
    rmdir "$GATE"
  fi
}
trap 'release_failed_gate "$?"' EXIT
[ ! -e /run/scuro-peer-setup ] || fail "A peering change is in progress"
[ ! -e "$SOURCE_GATE" ] || fail "A source upgrade is in progress. Finish it before installing a package."

if [ "$live" -ne 0 ] || [ -S "$SOCKET" ]; then
  if ! result=$("$SCURO" upgrade-check 2>&1); then
    printf '%s\n' "$result" >&2
    fail "Cannot confirm that the VMs are stopped and starts are blocked. Stop all VMs, then retry"
  fi
fi

# A reboot clears /run. This mark is on the disk, so it is still there after a power
# failure, and no VM starts with only some of the new files. The post-install step removes it.
if [ ! -e "$UNFINISHED" ]; then
  { [ -d /var/lib/scuro ] || mkdir -m 0755 /var/lib/scuro; } && : >"$UNFINISHED" && sync -f "$UNFINISHED" ||
    fail "Could not write $UNFINISHED. Check the disk"
fi
