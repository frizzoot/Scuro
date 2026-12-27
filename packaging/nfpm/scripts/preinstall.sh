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

# A restart clears /run. This mark on the disk outlasts a power cut, so that no VM
# starts with half of the new files. The post-install step removes it.
if [ ! -e "$UNFINISHED" ]; then
  { [ -d /var/lib/scuro ] || mkdir -m 0755 /var/lib/scuro; } && : >"$UNFINISHED" && sync -f "$UNFINISHED" ||
    fail "Could not write $UNFINISHED. Check the disk"
fi
