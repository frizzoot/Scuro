# shellcheck shell=sh
# Host setup shared by the source installer (packaging/install.sh) and the
# package hooks (packaging/nfpm/scripts). Source this file: it only defines
# functions. Privileged commands go through $SU, which the caller sets: empty
# when it already runs as root, "sudo" for the source installer. A function
# that fails says why on standard error and returns nonzero; the caller
# decides how to report it.

# VM uids. Must match scuro-helper's -uid-base and -max-vms defaults.
SCURO_VM_UID_BASE=64000
SCURO_VM_UID_LAST=64015

# trusted_tool NAME: print the absolute, symlink-resolved path of NAME found in
# the system directories only (not PATH, which a user can change), provided
# that neither the file nor any directory above it can be changed by anyone
# but root. The helper and the firewall unit run these programs as root.
trusted_tool() {
  for d in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do
    [ -x "$d/$1" ] || continue
    P=$(readlink -f "$d/$1") || continue
    D=$P
    while :; do
      ST=$(stat -c '%u %a' "$D") || return 1
      OWN=${ST% *}; PERM=${ST#* }
      [ "$OWN" = 0 ] || { echo "$D is not owned by root" >&2; return 1; }
      # the group and other digits of the mode must not have the write bit (2)
      if [ $(( (PERM / 10 % 10) & 2 )) -ne 0 ] || [ $(( (PERM % 10) & 2 )) -ne 0 ]; then
        echo "$D can be changed by users other than root" >&2; return 1
      fi
      [ "$D" = / ] && break
      D=$(dirname "$D")
    done
    printf '%s\n' "$P"
    return 0
  done
  return 1
}

# systemd_running: is systemd this host's init system? A container or a default
# WSL distribution has none, and systemctl cannot reach anything there.
# SCURO_SYSTEMD_RUN_DIR lets a test stand in for /run/systemd/system.
systemd_running() { [ -d "${SCURO_SYSTEMD_RUN_DIR:-/run/systemd/system}" ]; }

# check_admission: before the programs go away, make sure that no VM can run or
# start. With systemd, both services must be stopped. If one is running, or
# its socket is left behind, the daemon must confirm that VMs are stopped and
# starts are blocked. Without systemd no service can be running, and only a
# socket counts.
check_admission() {
  live=0
  if systemd_running; then
    for unit in scuro.service scuro-helper.service; do
      state=$(systemctl show "$unit" -p ActiveState --value) || {
        echo "Could not check $unit. Inspect: systemctl status scuro scuro-helper" >&2
        return 1
      }
      case "$state" in inactive|failed) ;; *) live=1 ;; esac
    done
  fi
  if [ "$live" -eq 0 ] && [ ! -S /run/scuro/daemon.sock ] && [ ! -S /run/scuro-helper/helper.sock ]; then return 0; fi
  if ! result=$(${SU:-sudo} /usr/local/bin/scuro upgrade-check 2>&1); then
    printf '%s\n' "$result" >&2
    echo "Could not confirm that VMs are stopped and starts are blocked. Stop all VMs, then retry" >&2
    return 1
  fi
}

# check_gpu_idle UNIT_DIR: give the operator the commands to release GPU
# handoffs and boot reservations before removing the files that manage them.
check_gpu_idle() (
  units=""
  if systemd_running; then
    units=$(systemctl list-units --all --full --no-legend --plain 'scuro-gpu@*.service' 'scuro-gpu-reserve@*.service') || {
      echo "Could not check GPU handoffs. Check systemctl and retry." >&2
      exit 1
    }
  fi
  blocked=0
  for unit in $(printf '%s\n' "$units" | awk '$1 ~ /^scuro-gpu@.*\.service$/ && $3 != "inactive" {print $1}'); do
    card=${unit#*@}; card=${card%.service}
    echo "GPU $card is with Scuro. Give it back: sudo scuro gpu give $card" >&2
    blocked=1
  done
  for unit in $(printf '%s\n' "$units" | awk '$1 ~ /^scuro-gpu-reserve@.*\.service$/ && $3 != "inactive" {print $1}'); do
    card=${unit#*@}; card=${card%.service}
    echo "GPU $card is reserved for VMs. Release it: sudo scuro gpu unreserve $card" >&2
    blocked=1
  done
  for link in "$1"/*.wants/scuro-gpu-reserve@*.service; do
    [ -L "$link" ] || [ -e "$link" ] || continue
    unit=${link##*/}
    card=${unit#*@}; card=${card%.service}
    echo "GPU $card is reserved at boot. Release it: sudo scuro gpu unreserve $card" >&2
    blocked=1
  done
  exit "$blocked"
)

# setup_service_user: create the scuro system user when it is missing, check
# that its uid is not root or a VM uid, and let it use the host TPM (group tss)
# to seal stored secrets. Prints the uid.
setup_service_user() {
  if ! id scuro >/dev/null 2>&1; then
    $SU useradd --system --no-create-home --shell /usr/sbin/nologin scuro || return 1
  fi
  _uid=$(id -u scuro) || return 1
  if [ "$_uid" -eq 0 ] || { [ "$_uid" -ge "$SCURO_VM_UID_BASE" ] && [ "$_uid" -le "$SCURO_VM_UID_LAST" ]; }; then
    echo "The scuro user has uid $_uid, which is reserved for root or VMs ($SCURO_VM_UID_BASE-$SCURO_VM_UID_LAST). Fix the account and retry" >&2
    return 1
  fi
  if getent group tss >/dev/null 2>&1 && ! id -nG scuro | tr ' ' '\n' | grep -qx tss; then
    $SU usermod -aG tss scuro || return 1
  fi
  printf '%s\n' "$_uid"
}

# setup_owner NAME: record which installer uses the data on this host, in
# /etc/scuro/installer: "package", or "source" for packaging/install.sh. dpkg keeps
# the purge hook of a removed package, and that hook deletes the data unless the
# file names another installer (packaging/nfpm/scripts/postremove.sh). Hooks that are
# already on hosts read this file, so do not change its path or what it means.
setup_owner() {
  $SU install -d -m 0755 /etc/scuro || return 1
  printf '%s\n' "$1" | $SU tee /etc/scuro/installer.new >/dev/null &&
    $SU chmod 0644 /etc/scuro/installer.new &&
    $SU mv -f /etc/scuro/installer.new /etc/scuro/installer
}

# setup_unit_settings UID KVM_GID QEMU NFT: write the host-specific values the
# units read: the helper's flags in /etc/scuro/helper.env and the firewall's
# nft path in a drop-in. The units themselves stay the same on every host.
setup_unit_settings() {
  $SU install -d -m 0755 /etc/scuro /etc/systemd/system/scuro-firewall.service.d || return 1
  printf 'SCURO_HELPER_ARGS=-daemon-uid=%s -kvm-gid=%s -qemu=%s\n' "$1" "$2" "$3" |
    $SU tee /etc/scuro/helper.env.new >/dev/null &&
    $SU chmod 0644 /etc/scuro/helper.env.new &&
    $SU mv -f /etc/scuro/helper.env.new /etc/scuro/helper.env || return 1
  printf '[Service]\nExecStart=\nExecStart=%s -f /etc/scuro/firewall.nft\nExecReload=\nExecReload=%s -f /etc/scuro/firewall.nft\nExecStop=\nExecStop=%s delete table inet scuro\n' "$4" "$4" "$4" |
    $SU tee /etc/systemd/system/scuro-firewall.service.d/nft.conf >/dev/null
}

# start_overrides UNIT DIR: print each drop-in in DIR that replaces the start
# command of the file UNIT with another one, so that the flags in UNIT have no
# effect. The drop-in of scuro peer enable repeats the command of the installer.
start_overrides() {
  _start=$(grep '^ExecStart=' "$1") || return 1
  for _dropin in "$2"/*.conf; do
    [ -e "$_dropin" ] || continue
    if grep '^ExecStart=.' "$_dropin" | grep -Fxvq -e "$_start"; then printf '%s\n' "$_dropin"; fi
  done
}

# setup_release_keys KERNEL_PUB IMAGE_PUB: on a fresh host, trust Scuro's
# release keys for kernels and images. An existing publisher directory, even
# an empty one after a key was revoked, is the administrator's list and is
# kept. Prints each kind it trusted.
setup_release_keys() {
  for _kind in kernel image; do
    _dest=/etc/scuro/$_kind-keys
    if $SU test -e "$_dest" || $SU test -L "$_dest"; then
      continue
    fi
    case "$_kind" in kernel) _src=$1 ;; image) _src=$2 ;; esac
    $SU install -d -m 0755 /etc/scuro "$_dest.new" &&
      $SU install -m 0644 "$_src" "$_dest.new/scuro-release.pub" &&
      $SU mv -nT -- "$_dest.new" "$_dest" || return 1
    printf '%s\n' "$_kind"
  done
}

# setup_users CLI UID: on a fresh host, allow UID to run the CLI. An existing
# list is kept, including accounts deliberately removed. Then check that the
# scuro service user can read it.
setup_users() {
  $SU "$1" user init "$2" >/dev/null || {
    echo "Could not set up /etc/scuro/users. Inspect the file and its permissions, then retry" >&2
    return 1
  }
  if id scuro >/dev/null 2>&1 && ! $SU runuser -u scuro -- test -r /etc/scuro/users; then
    echo "The scuro service user cannot read /etc/scuro/users. Fix its permissions, then retry" >&2
    return 1
  fi
}

# setup_firewall CLI UID PEERS NFT CHECK TMPDIR: generate the host ruleset
# (keeping the ports and ranges opened earlier) and install it with its
# settings. CHECK=1 has nft check the ruleset first, which needs a running
# kernel with nftables (not a chroot). With PEERS=0 a pending peer refresh is
# stopped so it cannot bring back old peer grants.
setup_firewall() {
  "$1" firewall -router-uid "$2" -vm-uids "$SCURO_VM_UID_BASE-$SCURO_VM_UID_LAST" \
    -allow-internal "${SCURO_ALLOW_INTERNAL:-}" -allow-host-ports "${SCURO_ALLOW_HOST_PORTS:-}" \
    -peers-enabled="$3" -saved /etc/scuro/firewall.json -settings-out "$6/firewall.json" > "$6/firewall.nft" || {
    echo "Could not generate the firewall ruleset" >&2
    return 1
  }
  if [ "$5" -eq 1 ]; then
    $SU "$4" -c -f "$6/firewall.nft" || { echo "nft rejected the generated ruleset (above)" >&2; return 1; }
  fi
  $SU install -d -m 0755 /etc/scuro || return 1
  if [ "$3" -eq 0 ]; then
    : > "$6/peers.disabled"
    $SU install -m 0644 "$6/peers.disabled" /etc/scuro/peers.disabled || return 1
    if [ "$5" -eq 1 ]; then
      for _u in scuro-firewall-refresh.path scuro-firewall-refresh.service; do
        if systemctl is-active --quiet "$_u"; then
          $SU systemctl stop "$_u" || { echo "Could not stop $_u" >&2; return 1; }
        fi
      done
    fi
  fi
  $SU install -m 0644 "$6/firewall.nft" /etc/scuro/firewall.nft &&
    $SU install -m 0644 "$6/firewall.json" /etc/scuro/firewall.json
}

# setup_debian_policy FILE: install the shipped debian policy, readable by
# every allowed user, unless /etc/scuro/policies/debian.json exists. Prints
# "kept" or "installed".
setup_debian_policy() {
  _dest=/etc/scuro/policies/debian.json
  $SU install -d -m 0755 /etc/scuro/policies || return 1
  if $SU test -e "$_dest" || $SU test -L "$_dest"; then
    echo kept
    return 0
  fi
  $SU install -m 0644 "$1" "$_dest" && echo installed
}

# setup_swtpm_apparmor FILE: swtpm's AppArmor profile (Ubuntu, Debian) only
# lets libvirt use it. Add Scuro's VM directories through the profile's own
# local include, replacing an earlier Scuro block. Returns 0 when done or not
# needed, 2 when the profile could not be reloaded.
setup_swtpm_apparmor() {
  _aa=/etc/apparmor.d/usr.bin.swtpm
  _local=/etc/apparmor.d/local/usr.bin.swtpm
  [ -f "$_aa" ] && grep -q 'local/usr.bin.swtpm' "$_aa" || return 0
  if $SU grep -q '^# BEGIN scuro' "$_local" 2>/dev/null; then
    $SU sed -i '/^# BEGIN scuro/,/^# END scuro/d' "$_local" || return 1
  fi
  $SU install -d -m 0755 /etc/apparmor.d/local && $SU touch "$_local" || return 1
  $SU sh -c 'cat "$1" >> "$2"' sh "$1" "$_local" || return 1
  command -v apparmor_parser >/dev/null 2>&1 && $SU apparmor_parser -r "$_aa" 2>/dev/null || return 2
}

# setup_services PEERS: enable the services and the peer firewall watcher
# that PEERS asks for, then restart the firewall before the helper and daemon,
# so the router never runs on stale rules.
setup_services() {
  $SU systemctl daemon-reload || { echo "Could not reload systemd" >&2; return 1; }
  $SU systemctl reset-failed scuro-firewall scuro-helper scuro 2>/dev/null || true
  $SU systemctl enable scuro-firewall scuro-helper scuro >/dev/null 2>&1 || { echo "Could not enable the services" >&2; return 1; }
  if [ "$1" -eq 1 ]; then
    $SU rm -f /etc/scuro/peers.disabled
    $SU systemctl enable --now scuro-firewall-refresh.path >/dev/null 2>&1 || { echo "Could not start scuro-firewall-refresh.path" >&2; return 1; }
  elif systemctl is-enabled --quiet scuro-firewall-refresh.path 2>/dev/null; then
    $SU systemctl disable --now scuro-firewall-refresh.path >/dev/null 2>&1 || echo "Could not stop scuro-firewall-refresh.path" >&2
  fi
  $SU systemctl restart scuro-firewall || { echo "Could not start the Scuro firewall" >&2; return 1; }
  $SU systemctl restart scuro-helper scuro || { echo "Could not start the Scuro services" >&2; return 1; }
}

# setup_wait_ready CLI: wait up to 10 seconds for the daemon to answer.
setup_wait_ready() {
  for _i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    "$1" ps >/dev/null 2>&1 && return 0
    sleep 0.5
  done
  echo "The services did not become ready" >&2
  return 1
}
