#!/bin/sh
# Remove a Scuro that packaging/install.sh installed, from source or from the
# release archive. VMs, images, vaults, keys and settings stay unless purged.
# The installer keeps a copy in /usr/local/libexec/scuro/packaging, which
# scuro uninstall runs. A removal that keeps data leaves that copy in place,
# so --purge works later without a source directory.
#
#   scuro uninstall [--check] [--purge | --yes]
#   sh packaging/uninstall.sh           remove the programs, services and firewall; keep data
#   sh packaging/uninstall.sh --purge   also delete VMs, images, vaults, keys and settings
#   sh packaging/uninstall.sh --check   list what would be removed; change nothing
#   sh packaging/uninstall.sh --yes     skip the prompt for removal that keeps data
#
# Run it as the normal user; it asks for sudo. Stop the VMs and give back
# any GPU first. Remove a packaged Scuro with its package manager instead.
set -eu

export PATH="${PATH:-/usr/bin:/bin}:/usr/local/sbin:/usr/sbin:/sbin"

HERE=$(cd "$(dirname "$0")" && pwd)
MODE=remove
PURGE=0
YES=0
for a in "$@"; do
  case "$a" in
    --check) MODE=check ;;
    --purge) PURGE=1 ;;
    --yes|-y) YES=1 ;;
    -h|--help) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $a (try --help)" >&2; exit 2 ;;
  esac
done

if [ "$PURGE" -eq 1 ] && [ "$YES" -eq 1 ]; then
  echo "Run --purge on its own and type delete to confirm." >&2
  exit 2
fi

# shellcheck disable=SC2034 # read by the functions in host-setup.sh
SU=sudo
# shellcheck source=host-setup.sh
. "$HERE/host-setup.sh"
UNIT_DIR=/etc/systemd/system
LIBEXEC=/usr/local/libexec/scuro
POLKIT_RULE=/etc/polkit-1/rules.d/50-scuro-gpu.rules
MODULES_CONF=/etc/modules-load.d/scuro.conf
AA_PROFILE=/etc/apparmor.d/usr.bin.swtpm
AA_LOCAL=/etc/apparmor.d/local/usr.bin.swtpm
PROGRAMS="/usr/local/bin/scuro /usr/local/bin/scuro-helper /usr/local/bin/scuro-agent"
COMPLETIONS="/usr/local/share/bash-completion/completions/scuro /usr/local/share/zsh/site-functions/_scuro /usr/local/share/fish/vendor_completions.d/scuro.fish"
# Stop order: the peer watcher first, the firewall after the runtime.
SERVICES="scuro-firewall-refresh.path scuro-firewall-refresh.service scuro.service scuro-helper.service scuro-firewall.service"
UNITS="$SERVICES scuro-gpu@.service scuro-gpu-reserve@.service"
RUNTIME="/run/scuro /run/scuro-helper /run/scuro-gpu-taken"
SOURCE_GATE=/run/scuro-upgrade-source
SOURCE_LOCK=/run/scuro-upgrade-source.lock
PACKAGE_GATE=/run/scuro-upgrade-package
GUARD_CREATED=0
REMOVAL_STARTED=0
SYSTEM_DATA="/etc/scuro /var/lib/scuro /var/lib/scuro-daemon /var/log/scuro /var/cache/mkosi/scuro"
# A relative path in these variables counts as not set, as the XDG rules say.
DEFAULT_CONFIG=$HOME/.config/scuro
case "${XDG_CONFIG_HOME:-}" in
  /*) CONFIG=$XDG_CONFIG_HOME/scuro ;;
  *) CONFIG=$DEFAULT_CONFIG ;;
esac
DEFAULT_STATE=$HOME/.local/state/scuro
case "${XDG_STATE_HOME:-}" in
  /*) STATE=$XDG_STATE_HOME/scuro ;;
  *) STATE=$DEFAULT_STATE ;;
esac
KERNEL_WORK=$HOME/scuro-kernel
USERS_FILE=/etc/scuro/users
# What stays for the other users that may run Scuro, when the uninstaller kept the data.
KEPT_UNINSTALLER="$LIBEXEC/packaging/uninstall.sh $LIBEXEC/packaging/host-setup.sh $LIBEXEC/packaging/ui.sh"
# Positional arguments preserve spaces in user paths.
set -- "$CONFIG"
[ "$CONFIG" = "$DEFAULT_CONFIG" ] || set -- "$@" "$DEFAULT_CONFIG"
set -- "$@" "$STATE"
[ "$STATE" = "$DEFAULT_STATE" ] || set -- "$@" "$DEFAULT_STATE"
set -- "$@" "$KERNEL_WORK"

# ---------------------------------------------------------------- output
TOTAL_STEPS=4
[ "$MODE" = check ] && TOTAL_STEPS=2
# shellcheck source=ui.sh
. "$HERE/ui.sh"
die()  { printf '\n%s%s %s%s\n' "$C_BAD" "$T_BAD" "$*" "$C_OFF" >&2; exit 1; }

# present PATH: does PATH exist, as root sees it?
present() { sudo test -e "$1" || sudo test -L "$1"; }
# unit_known UNIT: does systemd have a unit file or a loaded unit by that name?
unit_known() {
  [ -e "$UNIT_DIR/$1" ] && return 0
  [ "$(systemctl show "$1" -p LoadState --value 2>/dev/null || true)" = loaded ]
}
nft_tool() {
  for d in /usr/sbin /usr/bin /sbin /bin; do
    [ -x "$d/nft" ] && { printf '%s\n' "$d/nft"; return 0; }
  done
  return 1
}

# libexec_installed: is there more in LIBEXEC than the uninstaller that a removal keeps?
libexec_installed() {
  [ -e "$LIBEXEC" ] || return 1
  [ -n "$(sudo find "$LIBEXEC" -mindepth 1 \
    ! -path "$LIBEXEC/packaging" ! -path "$LIBEXEC/packaging/uninstall.sh" \
    ! -path "$LIBEXEC/packaging/host-setup.sh" ! -path "$LIBEXEC/packaging/ui.sh" -print -quit)" ]
}

# other_user_folders: NAME and directory of each Scuro directory that belongs to another user the
# list in /etc/scuro/users allows. A purge does not touch them. Call it before the list is deleted.
other_user_folders() {
  mine=$(id -u)
  sudo awk '$1 ~ /^[0-9]+$/ { print $1 }' "$USERS_FILE" 2>/dev/null | while read -r uid; do
    [ "$uid" != "$mine" ] || continue
    entry=$(getent passwd "$uid") || continue
    home=$(printf '%s\n' "$entry" | cut -d: -f6)
    [ -n "$home" ] || continue
    for p in "$home/.config/scuro" "$home/.local/state/scuro" "$home/scuro-kernel"; do
      ! sudo test -e "$p" || printf '%s  %s\n' "${entry%%:*}" "$p"
    done
  done
}

check_no_package() {
  if [ -e /usr/lib/systemd/system/scuro.service ] || [ -e /usr/bin/scuro ]; then
    die "Scuro is installed through a package manager. Remove it with that package manager (docs/getting-started.md)"
  fi
}

check_idle() {
  check_gpu_idle "$UNIT_DIR" || die "Could not confirm that GPUs are available to the host"
  uids=$(sudo ps -e -o uid=) || die "Could not check for running VMs"
  if printf '%s\n' "$uids" | awk -v lo="$SCURO_VM_UID_BASE" -v hi="$SCURO_VM_UID_LAST" '
    $1 >= lo && $1 <= hi { found=1 }
    END { exit !found }
  '; then
    die "VMs are still running. Stop each one first: scuro stop NAME (scuro ps lists them)"
  fi
}

# A process snapshot is sufficient only after both VM services are stopped.
# A live install must confirm that its VM start guard is in effect
# (check_admission, in host-setup.sh).

release_guard() {
  status=$1
  if [ "$status" -eq 0 ] || { [ "$REMOVAL_STARTED" -eq 0 ] && [ "$GUARD_CREATED" -eq 1 ]; }; then
    sudo rmdir "$SOURCE_GATE" || {
      printf 'Could not clear the Scuro removal guard at %s. Run the uninstaller again.\n' "$SOURCE_GATE" >&2
      exit 1
    }
    [ "$status" -ne 0 ] || sudo rm -f /var/lib/scuro/install-unfinished
  elif [ "$REMOVAL_STARTED" -eq 1 ]; then
    printf 'VM starts are blocked while removal is incomplete. Run the uninstaller again.\n' >&2
  fi
}

printf '%sScuro %s%s  %s%s on %s, %s%s\n' "$C_HEAD" "$([ "$MODE" = check ] && echo uninstall check || echo uninstall)" "$C_OFF" \
  "$C_DIM" "$(id -un)" "$(uname -n)" "$(date '+%Y-%m-%d %H:%M')" "$C_OFF"

# ---------------------------------------------------------------- 1. checks
step "Checks"
[ "$(id -u)" -ne 0 ] || die "Run this as a normal user, not root. It calls sudo itself"
check_no_package
printf '\nThis needs sudo to read and change system files.\n'
sudo -v || die "Cannot get root access with sudo. Run sudo -v and fix any reported problem"

# Is there anything to remove?
FOUND=0
for f in $PROGRAMS; do [ -e "$f" ] && FOUND=1; done
if libexec_installed; then FOUND=1; fi
for u in $UNITS; do [ -e "$UNIT_DIR/$u" ] && FOUND=1; done
DATA_FOUND=0
for d in $SYSTEM_DATA "$@"; do present "$d" && DATA_FOUND=1; done
if [ "$FOUND" -eq 0 ] && [ ! -e "$SOURCE_GATE" ] &&
   { [ "$PURGE" -eq 0 ] || [ "$DATA_FOUND" -eq 0 ]; }; then
  ok "Scuro is not installed on this host"
  [ "$DATA_FOUND" -eq 0 ] || info "Scuro data is still here. Add --purge to delete it"
  exit 0
fi

check_idle
ok "No VMs are running and no GPUs are assigned or reserved"

if [ "$PURGE" -eq 1 ]; then
  for d in $SYSTEM_DATA "$@"; do
    sudo test -L "$d" && bad "$d is a symbolic link. Inspect its target and remove it yourself"
  done
  # A mounted vault or disk must not be deleted through its mount.
  MOUNTED=$(awk '{print $5}' /proc/self/mountinfo | grep -E '^/var/lib/scuro(-daemon)?(/|$)' | tr '\n' ' ' || true)
  [ -z "$MOUNTED" ] || bad "Scuro storage is still mounted: ${MOUNTED% }. Stop the VMs that use it"
  if sudo test -d /var/lib/scuro/vram-dirty && [ -n "$(sudo find /var/lib/scuro/vram-dirty -mindepth 1 -print -quit)" ]; then
    warn "A graphics card may still hold a VM's memory. Power the host off once to clear it"
  fi
fi
[ "$N_BAD" -eq 0 ] || die "$N_BAD check(s) failed. Nothing was changed. Fix the problems above and run this again"

# ---------------------------------------------------------------- 2. plan
step "What changes"
for f in $PROGRAMS; do [ -e "$f" ] && info "Remove $f"; done
if [ "$PURGE" -eq 1 ]; then
  [ -e "$LIBEXEC" ] && info "Remove $LIBEXEC (uninstaller, GPU hand-off and build files)"
elif libexec_installed; then
  info "Remove the GPU hand-off and build files in $LIBEXEC"
  ok "Keep the uninstaller in $LIBEXEC/packaging"
fi
for f in $COMPLETIONS; do [ -e "$f" ] && info "Remove $f"; done
for u in $UNITS; do [ -e "$UNIT_DIR/$u" ] && info "Remove $UNIT_DIR/$u"; done
[ -e "$UNIT_DIR/scuro-firewall.service.d/nft.conf" ] && info "Remove $UNIT_DIR/scuro-firewall.service.d/nft.conf"
NFT=$(nft_tool) || NFT=""
if [ -n "$NFT" ] && sudo "$NFT" list table inet scuro >/dev/null 2>&1; then
  info "Remove the inet scuro firewall table"
fi
[ -e "$MODULES_CONF" ] && info "Remove $MODULES_CONF (modules stay loaded until reboot)"
[ -e "$POLKIT_RULE" ] && info "Remove $POLKIT_RULE"
SSH_CONFIG=$HOME/.ssh/config
SSH_BLOCK=0
if [ -f "$SSH_CONFIG" ] && grep -q '^# >>> scuro: ' "$SSH_CONFIG" 2>/dev/null; then
  SSH_BLOCK=1
  info "Remove the scuro settings from ~/.ssh/config (scuro ssh -setup added them)"
fi
DOCS=/usr/local/share/doc/scuro
[ -e "$DOCS" ] && info "Remove $DOCS"
SHARE=/usr/local/share/scuro
[ -e "$SHARE" ] && info "Remove $SHARE (image recipes)"
AA_BLOCK=0
if [ -f "$AA_LOCAL" ] && grep -q '^# BEGIN scuro' "$AA_LOCAL" 2>/dev/null; then
  AA_BLOCK=1
  info "Remove Scuro's lines from $AA_LOCAL"
fi

plan_data() {
  if [ "$PURGE" -eq 1 ]; then
    printf '   %s%s Delete %s%s\n' "$C_BAD" "$T_WARN" "$1" "$C_OFF"
  else
    ok "Keep $1"
  fi
}
for u in scuro scuro-helper scuro-firewall; do
  for d in "$UNIT_DIR/$u.service.d"/*.conf; do
    [ -e "$d" ] || continue
    [ "$d" = "$UNIT_DIR/scuro-firewall.service.d/nft.conf" ] && continue
    plan_data "$d"
  done
done
for d in $SYSTEM_DATA "$@"; do
  if present "$d"; then plan_data "$d"; fi
done
if [ -n "${SCURO_KERNEL_DIR:-}" ] && [ "$SCURO_KERNEL_DIR" != "$KERNEL_WORK" ]; then
  ok "Keep custom kernel build directory $SCURO_KERNEL_DIR"
fi
if id scuro >/dev/null 2>&1; then plan_data "the scuro service user"; fi

if [ "$MODE" = check ]; then
  printf '\n%sChecks passed.%s Nothing was changed.\n' "$C_OK" "$C_OFF"
  exit 0
fi

if [ "$YES" -eq 0 ]; then
  if [ "$PURGE" -eq 1 ]; then
    [ -t 0 ] || die "Run the purge in a terminal and type delete to confirm"
    printf '\n%sThis permanently deletes every VM, vault and image, and your signing keys.%s\n' "$C_BAD" "$C_OFF"
    printf 'Type delete to continue: '
    read -r answer || answer=""
    [ "$answer" = delete ] || die "Cancelled. Nothing was changed"
  else
    [ -t 0 ] || die "Run the uninstaller in a terminal or add --yes to keep data and skip confirmation"
    printf '\nRemove Scuro from this host? [y/N] '
    read -r answer || answer=""
    case "$answer" in y|Y|yes|Yes) ;; *) die "Cancelled. Nothing was changed" ;; esac
  fi
fi
sudo -v || die "Cannot get root access with sudo. Run sudo -v and fix any reported problem"

# Hold the installer lock and block admission before the final VM check.
sudo sh -c 'umask 022; set -C; : > "$1"' sh "$SOURCE_LOCK" 2>/dev/null ||
  [ -f "$SOURCE_LOCK" ] || die "Could not create the Scuro removal lock"
exec 9<"$SOURCE_LOCK"
flock -n 9 || die "Another Scuro install or removal is running"
if [ ! -d "$SOURCE_GATE" ]; then
  sudo mkdir -m 0755 "$SOURCE_GATE" || die "Could not block VM starts during removal"
  GUARD_CREATED=1
fi
trap 'release_guard "$?"' EXIT
[ ! -e "$PACKAGE_GATE" ] || die "Finish the package operation before removing Scuro"
check_no_package
check_admission || die "VMs may still run or start. Resolve the problem above and run this again"
check_idle

# ---------------------------------------------------------------- 3. services
REMOVAL_STARTED=1
step "Services"
if systemd_running; then
  for u in $SERVICES; do
    unit_known "$u" || continue
    sudo systemctl disable --now "$u" >/dev/null 2>&1 || die "Could not stop $u. Inspect sudo systemctl status $u"
  done
  if systemctl is-active --quiet scuro-gpu-revert.timer 2>/dev/null; then
    sudo systemctl stop scuro-gpu-revert.timer || die "Could not stop scuro-gpu-revert.timer"
  fi
  ok "Scuro services stopped and disabled"
else
  info "systemd is not running here, so there are no Scuro services to stop"
fi
# Stopping scuro-firewall deletes the table. Make sure, in case it was not running.
if [ -n "$NFT" ] && sudo "$NFT" list table inet scuro >/dev/null 2>&1; then
  sudo "$NFT" delete table inet scuro || die "Could not remove the inet scuro firewall table"
fi
ok "Firewall table removed"
for u in $UNITS; do
  [ -e "$UNIT_DIR/$u" ] && sudo rm -f -- "$UNIT_DIR/$u"
done
sudo rm -f -- "$UNIT_DIR/scuro-firewall.service.d/nft.conf"
if [ "$PURGE" -eq 1 ]; then
  for u in scuro scuro-helper scuro-firewall; do sudo rm -rf -- "$UNIT_DIR/$u.service.d"; done
else
  sudo rmdir -- "$UNIT_DIR/scuro-firewall.service.d" 2>/dev/null || true
fi
if systemd_running; then
  sudo systemctl daemon-reload || die "Could not reload systemd"
  sudo systemctl reset-failed 'scuro*' 2>/dev/null || true
fi
ok "systemd units removed"

# ---------------------------------------------------------------- 4. files
step "Files"
if [ "$SSH_BLOCK" -eq 1 ]; then
  if /usr/local/bin/scuro ssh -setup -remove >/dev/null 2>&1; then
    ok "Scuro settings removed from ~/.ssh/config"
  else
    warn "Could not edit ~/.ssh/config. Delete the lines between '# >>> scuro' and '# <<< scuro <<<' yourself"
  fi
fi
# shellcheck disable=SC2086 # fixed paths without spaces
sudo rm -f -- $PROGRAMS $COMPLETIONS "$MODULES_CONF" "$POLKIT_RULE"
if [ "$PURGE" -eq 1 ]; then
  sudo rm -rf -- "$LIBEXEC" "$DOCS" "$SHARE"
else
  sudo rm -rf -- "$DOCS" "$SHARE"
  if [ -e "$LIBEXEC" ]; then
    # shellcheck disable=SC2086 # fixed paths without spaces
    keep=$(for f in $KEPT_UNINSTALLER; do printf ' ! -path %s' "$f"; done)
    # The uninstaller stays, so a later --purge needs no source directory.
    # shellcheck disable=SC2086
    sudo find "$LIBEXEC" -mindepth 1 ! -path "$LIBEXEC/packaging" $keep -delete ||
      die "Could not remove the files in $LIBEXEC"
  fi
fi
ok "Programs, guides, image recipes, shell completion and GPU hand-off files removed"
# shellcheck disable=SC2086
sudo rm -rf -- $RUNTIME
if [ "$AA_BLOCK" -eq 1 ]; then
  sudo sed -i '/^# BEGIN scuro/,/^# END scuro/d' "$AA_LOCAL" || die "Could not edit $AA_LOCAL"
  if [ -f "$AA_PROFILE" ] && command -v apparmor_parser >/dev/null 2>&1 && sudo apparmor_parser -r "$AA_PROFILE" 2>/dev/null; then
    ok "swtpm AppArmor profile restored"
  else
    warn "Could not reload the swtpm AppArmor profile. Run sudo apparmor_parser -r $AA_PROFILE"
  fi
fi

if [ "$PURGE" -eq 1 ]; then
  OTHERS=$(other_user_folders || true)
  for d in $SYSTEM_DATA; do
    present "$d" || continue
    sudo rm -rf --one-file-system -- "$d" || die "Could not delete $d"
  done
  for d do
    [ -e "$d" ] || [ -L "$d" ] || continue
    rm -rf --one-file-system -- "$d" || die "Could not delete $d. Check its owner and retry."
  done
  ok "Scuro data deleted"
  if id scuro >/dev/null 2>&1; then
    sudo userdel scuro || die "Could not delete the scuro service user"
  fi
  if getent group scuro >/dev/null 2>&1; then
    sudo groupdel scuro || warn "Could not delete the scuro group. Run sudo groupdel scuro"
  fi
  ok "scuro service user deleted"
fi

# ---------------------------------------------------------------- summary
printf '\n%sScuro is removed.%s\n' "$C_OK" "$C_OFF"
if [ "$PURGE" -eq 0 ]; then
  printf 'The data was kept. To delete it too, run:\n'
  printf '    sh %s/packaging/uninstall.sh --purge\n' "$LIBEXEC"
  printf 'To reinstall with this data, use the original install command.\n'
elif [ -n "${OTHERS:-}" ]; then
  printf 'These directories belong to other users and were not deleted. Each user can delete their own:\n'
  printf '%s\n' "$OTHERS" | sed 's/^/    /'
fi
case "$HERE" in
  "$LIBEXEC/packaging") ;;
  *) printf 'The source directory %s was not changed. Delete it if it is no longer needed.\n' "${HERE%/packaging}" ;;
esac
