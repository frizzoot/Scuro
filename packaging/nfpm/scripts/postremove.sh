#!/bin/sh
# Debian purge: delete what a plain removal keeps (settings, keys, images and vaults).
# Removal, upgrades, and the rpm and Arch packages leave that data in place.
# dpkg runs this file long after a removal, when a source or archive install may use
# the same data. Then the purge clears only the package record.
set -eu
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

DATA="/etc/scuro /var/lib/scuro /var/lib/scuro-daemon /var/log/scuro /var/cache/mkosi/scuro"

# The lock that the source installer and uninstaller hold.
LOCK=/run/scuro-upgrade-source.lock
UNINSTALLER=/usr/local/libexec/scuro/packaging/uninstall.sh

note() { printf 'scuro: %s\n' "$*"; }

# other_install ROOT: does an install that is not this package use the data below
# ROOT? The installer that used it last wrote its name to /etc/scuro/installer. An
# unreadable name counts as another install. So do programs or units of a source
# install without that file. A unit that links to /dev/null is only masked.
other_install() {
  if [ -e "$1/etc/scuro/installer" ] || [ -L "$1/etc/scuro/installer" ]; then
    [ "$(cat "$1/etc/scuro/installer" 2>/dev/null)" = package ] || return 0
  fi
  for f in "$1"/usr/local/bin/scuro "$1"/usr/local/bin/scuro-helper "$1"/usr/local/bin/scuro-agent \
           "$1"/etc/systemd/system/scuro.service "$1"/etc/systemd/system/scuro-helper.service; do
    [ -e "$f" ] || [ -L "$f" ] || continue
    [ "$(readlink "$f")" = /dev/null ] || return 0
  done
  return 1
}

# purge_data ROOT MOUNTINFO: delete Scuro's system data below ROOT ("" on a real host).
# It never follows a symbolic link and never deletes through a mount. It reads
# the mount list once, before the first deletion, and deletes nothing when the
# list cannot be read or has no root mount. It fails when any data stays.
purge_data() {
  root=$1
  mounts=$2
  if ! points=$(awk 'NF >= 5 { print $5 }' "$mounts" 2>/dev/null) ||
     ! printf '%s\n' "$points" | grep -qx /; then
    note "Could not read the mount list in $mounts. Nothing was deleted"
    return 1
  fi
  left=0
  for d in $DATA; do
    p=$root$d
    if [ -L "$p" ]; then
      note "Left $d in place. It is a symbolic link"
      left=1
      continue
    fi
    [ -e "$p" ] || continue
    if printf '%s\n' "$points" | awk -v d="$d" '$0 == d || index($0, d "/") == 1 { found = 1 } END { exit !found }'; then
      note "Left $d in place. A vault or disk is still mounted there"
      left=1
      continue
    fi
    rm -rf --one-file-system -- "$p" || true
    if [ -e "$p" ] || [ -L "$p" ]; then
      note "Could not delete all of $d"
      left=1
    fi
  done
  rm -f -- "$root/etc/systemd/system/scuro-firewall.service.d/nft.conf"
  rmdir -- "$root/etc/systemd/system/scuro-firewall.service.d" 2>/dev/null || true
  return "$left"
}

# other_user_folders USERS_FILE: the directories of each listed user that a purge does not touch.
other_user_folders() {
  [ -r "$1" ] || return 0
  awk '$1 ~ /^[0-9]+$/ { print $1 }' "$1" | while read -r uid; do
    entry=$(getent passwd "$uid") || continue
    home=$(printf '%s\n' "$entry" | cut -d: -f6)
    [ -n "$home" ] || continue
    for p in "$home/.config/scuro" "$home/.local/state/scuro" "$home/scuro-kernel"; do
      [ ! -e "$p" ] || printf '    %s  %s\n' "${entry%%:*}" "$p"
    done
  done
}

[ "${SCURO_POSTREMOVE_FUNCTIONS_ONLY:-}" != 1 ] || return 0 2>/dev/null || exit 0
[ "${1:-}" = purge ] || exit 0

(umask 022; set -C; : >"$LOCK") 2>/dev/null || [ -f "$LOCK" ] || {
  note "Could not create $LOCK. Nothing was deleted"
  exit 1
}
exec 9<"$LOCK"
if ! flock -n 9; then
  note "Another Scuro install or removal is running. Nothing was deleted"
  note "When it is done, run: sudo dpkg --purge scuro"
  exit 1
fi
if other_install ""; then
  note "The Scuro data was kept. It belongs to an install from source or from the archive"
  [ ! -e "$UNINSTALLER" ] || note "To delete it, run as a normal user: sh $UNINSTALLER --purge"
  exit 0
fi

others=$(other_user_folders /etc/scuro/users || true)
if [ -n "$others" ]; then
  note "These directories belong to users and were not deleted. Each user can delete their own:"
  printf '%s\n' "$others"
fi
if ! purge_data "" /proc/self/mountinfo; then
  # The data left may belong to the scuro user, so it stays too, and the
  # failed purge keeps the package listed so that it can run again.
  note "The purge is incomplete. The scuro user and group stay with the data that is left"
  note "Resolve the problems above, then run: sudo dpkg --purge scuro"
  exit 1
fi
if id scuro >/dev/null 2>&1; then
  userdel scuro || note "Could not delete the scuro user. Run: sudo userdel scuro"
fi
if getent group scuro >/dev/null 2>&1; then
  groupdel scuro || note "Could not delete the scuro group. Run: sudo groupdel scuro"
fi
exit 0
