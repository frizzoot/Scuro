#!/bin/sh
# Check the upgrade from the installed version of Scuro to a package, with a
# real VM: its vault keeps its files, and the new version restores a backup of
# the old one.
#
#   sh tools/check/upgrade-check.sh [-all] PACKAGE
#
#   PACKAGE     the .deb, .rpm or .pkg.tar.zst file of the new version
#   -all        run also if the host has other vaults. The check upgrades the
#               kernel, the images and the vaults of the host, without a backup
#
# Run it as the normal user, on a test host that has the earlier version from
# its package. No VM can run. It needs sudo, room for two vaults (12 GiB for
# Debian) and about 20 minutes, because the first start installs Debian. The
# check makes one VM under an unused name and removes it at the end. The new
# version stays installed. The exit status is 0 when every check passed, and 1
# when one failed.
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
# shellcheck source=../../packaging/ui.sh
. "$ROOT/packaging/ui.sh"

usage() { sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; }
DO_ALL=0 PACKAGE=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -all) DO_ALL=1 ;;
    -h|--help) usage; exit 0 ;;
    -*) usage >&2; exit 2 ;;
    *)
      [ -z "$PACKAGE" ] || { usage >&2; exit 2; }
      PACKAGE=$1
      ;;
  esac
  shift
done
[ -n "$PACKAGE" ] || { usage >&2; exit 2; }
refuse() { cli_error "$1"; exit 2; }
[ -f "$PACKAGE" ] || refuse "No file $PACKAGE"
# apt and dnf take a name without a slash as the name of a package.
PACKAGE=$(cd "$(dirname "$PACKAGE")" && pwd)/$(basename "$PACKAGE")
[ "$(id -u)" -ne 0 ] || refuse "Run this check as the normal user that uses Scuro, not as root"
command -v scuro >/dev/null 2>&1 || refuse "Install the package of the earlier version first"

install_package() {
  case "$PACKAGE" in
    *.deb) sudo env DEBIAN_FRONTEND=noninteractive dpkg -i "$PACKAGE" ;;
    *.rpm) sudo rpm -U "$PACKAGE" ;;
    *.pkg.tar.zst) sudo pacman -U --noconfirm "$PACKAGE" ;;
    *) echo "$PACKAGE is not a .deb, .rpm or .pkg.tar.zst file"; return 1 ;;
  esac
}
version() { scuro version 2>/dev/null | head -n 1; }

OLD=$(version)
[ -n "$OLD" ] || refuse "The installed Scuro does not answer. Run scuro doctor"
RUNNING=$(scuro ps 2>/dev/null) || refuse "Could not read the VM list. Run scuro doctor"
[ -z "$RUNNING" ] || refuse "VMs are running. Stop them first"
VAULTS=$(scuro vault ls 2>/dev/null) || refuse "Could not read the vault list. Run scuro doctor"
VAULTS=$(printf '%s\n' "$VAULTS" | sed 1d)
if [ -n "$VAULTS" ] && [ "$DO_ALL" -eq 0 ]; then
  cli_error "This host has other vaults, and the check upgrades them too"
  cli_hint "Use a test host, or add -all if these vaults can change"
  exit 2
fi
sudo -n true 2>/dev/null || sudo -v || exit 2
(while sleep 50; do sudo -n true || exit; done) 2>/dev/null &
SUDO_PID=$!

WORK=$(mktemp -d "${TMPDIR:-/var/tmp}/scuro-upgrade-check.XXXXXX") || exit 1
LOG=$WORK/check.log
: >"$LOG"
VM=upgrade-check-$(tr -d '-' </proc/sys/kernel/random/uuid | cut -c 1-12)
BACKUP=$WORK/vault.backup
MADE=0
FAILED=0

# check DESCRIPTION COMMAND...: one line per check. A failed check ends the
# run, because each one needs the one before it.
check() {
  desc=$1; shift
  printf '== %s\n' "$desc" >>"$LOG"
  if "$@" </dev/null >"$WORK/last" 2>&1; then
    cat "$WORK/last" >>"$LOG"
    ok "$desc"
    return 0
  fi
  cat "$WORK/last" >>"$LOG"
  bad "$desc"
  tail -n 4 "$WORK/last" | sed 's/^/        /'
  FAILED=1
  finish
}

# cleanup removes the VM, its vault and the backup. The name is random, so
# nothing else on the host has it.
cleanup() {
  trap - EXIT INT TERM HUP
  kill "$SUDO_PID" 2>/dev/null
  rm -rf "$WORK/keys" "$WORK/last" "$BACKUP" "$BACKUP.image" "$WORK"/.scuro-vault-backup-*
  [ "$MADE" -eq 1 ] || return 0
  scuro stop "$VM" >>"$LOG" 2>&1
  scuro rm -y "$VM" >>"$LOG" 2>&1
  scuro vault rm -y "$VM" >>"$LOG" 2>&1
  if scuro vault ls 2>/dev/null | grep -q "^$VM "; then
    cli_warn "The vault $VM is still there. Remove it with scuro vault rm $VM"
  fi
}

finish() {
  cleanup
  printf '\n'
  if [ "$FAILED" -eq 0 ]; then cli_ok "Upgrade check passed"; else cli_error "Upgrade check failed"; fi
  cli_rows "Host" "$(sed -n 's/^PRETTY_NAME="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' /etc/os-release | head -n 1), kernel $(uname -r)" \
    "Before" "$OLD" "After" "$(version)" "Checks" "$N_OK passed, $N_BAD failed" "Log" "$LOG"
  exit "$FAILED"
}
trap 'cleanup; exit 130' INT TERM HUP
trap cleanup EXIT

# --- the checks ------------------------------------------------------------

make_vm() { scuro create -hostname "$VM" "$VM" && MADE=1; }
start_vm() { scuro start "$VM"; }
stop_vm() { scuro stop "$VM"; }
# wait_ssh SECONDS: wait until a command in the VM works.
wait_ssh() {
  waited=0
  until scuro ssh -check "$VM" && timeout 60 scuro ssh "$VM" true; do
    [ "$waited" -lt "$1" ] || return 1
    sleep 5
    waited=$((waited + 5))
  done
}
write_files() {
  scuro ssh "$VM" "echo $VM > kept; echo $VM | sudo tee /root/kept; sync"
}
read_files() {
  read_back=$(scuro ssh "$VM" "cat kept; sudo cat /root/kept; uname -r") || return 1
  printf '%s\n' "$read_back"
  [ "$(printf '%s\n' "$read_back" | grep -cx "$VM")" -eq 2 ]
}
back_up() {
  mkdir -m 0700 "$WORK/keys" &&
    scuro vault keygen -dir "$WORK/keys/vault" &&
    scuro vault backup -with-image -recipient-file "$WORK/keys/vault/recipient.pub" -o "$BACKUP" "$VM"
}
refused_while_running() {
  if install_package; then
    echo "The package manager installed the package"
    return 1
  fi
  [ "$(version)" = "$OLD" ]
}
install_new() { install_package && [ "$(version)" != "$OLD" ]; }
has_vault() { scuro vault ls | grep "^$VM "; }
upgrade_all() { scuro upgrade -y -no-backup; }
up_to_date() { scuro upgrade -check; }
verify_backup() { scuro vault verify -identity "$WORK/keys/vault/identity.key" "$BACKUP"; }
restore_backup() {
  scuro vault rm -y "$VM" &&
    scuro vault restore -identity "$WORK/keys/vault/identity.key" -image "$BACKUP.image" "$VM" "$BACKUP"
}

step "With $OLD"
check "A Debian VM is created" make_vm
check "It starts" start_vm
check "Debian is installed and answers over SSH" wait_ssh 3600
check "Two files are written into it" write_files
check "It stops" stop_vm
check "Its vault is backed up with the image" back_up
check "It starts again" start_vm
check "The package is refused while a VM runs" refused_while_running
check "The VM stops" stop_vm

step "With the new package"
check "The package is installed" install_new
check "The vault is still there" has_vault
check "The VM starts with its earlier image" start_vm
check "It answers over SSH" wait_ssh 600
check "Both files are there" read_files
check "It stops" stop_vm
check "The kernel, the image and the vault are upgraded" upgrade_all
check "Nothing is out of date" up_to_date
check "The VM starts with the new image" start_vm
check "It answers over SSH" wait_ssh 600
check "Both files are there" read_files
check "It stops" stop_vm

step "The backup of the earlier version"
check "The backup is verified" verify_backup
check "It is restored in place of the vault" restore_backup
check "The restored vault is upgraded" upgrade_all
check "The VM starts with it" start_vm
check "It answers over SSH" wait_ssh 600
check "Both files are there" read_files
check "It stops" stop_vm
finish
