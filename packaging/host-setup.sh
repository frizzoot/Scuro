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

# qemu_program: the QEMU program that runs VMs on this host. KVM cannot run a
# guest of another architecture. Must match machines in internal/vm.
qemu_program() {
  case "$(uname -m)" in
    aarch64) echo qemu-system-aarch64 ;;
    *) echo qemu-system-x86_64 ;;
  esac
}

# missing_controllers [FILE]: the cgroup controllers that Scuro limits VMs with
# and this host does not offer. Must match Controllers in internal/helperipc.
missing_controllers() {
  awk '{ for (i=1; i<=NF; i++) have[$i]=1 }
    END { n = split("memory cpu pids", want, " ")
      for (i=1; i<=n; i++) if (!(want[i] in have)) printf "%s%s", (sep++ ? " " : ""), want[i] }' \
    "${1:-/sys/fs/cgroup/cgroup.controllers}"
}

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

# host_has_card CARD: does a driver of the host use this card, or is it gone from
# the host? SCURO_PCI_DIR lets a test stand in for /sys/bus/pci/devices.
host_has_card() {
  dev=${SCURO_PCI_DIR:-/sys/bus/pci/devices}/$1
  [ -e "$dev" ] || return 0
  driver=$(readlink "$dev/driver") && [ "${driver##*/}" != vfio-pci ]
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
  for unit in $(printf '%s\n' "$units" | awk '$1 ~ /^scuro-gpu@.*\.service$/ && $3 != "inactive" && $3 != "failed" {print $1}'); do
    card=${unit#*@}; card=${card%.service}
    echo "GPU $card is with Scuro. Give it back: sudo scuro gpu give $card" >&2
    blocked=1
  done
  # A hand-over that fails leaves the card with the host. A return that fails may not,
  # and scuro gpu give cannot return a card that it does not know as handed over.
  for unit in $(printf '%s\n' "$units" | awk '$1 ~ /^scuro-gpu@.*\.service$/ && $3 == "failed" {print $1}'); do
    card=${unit#*@}; card=${card%.service}
    host_has_card "$card" && continue
    echo "The return of GPU $card to the host failed. Repeat it: sudo scuro gpu take $card, then sudo scuro gpu give $card" >&2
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

# make_dir DIR: create DIR, and put its name on the disk.
make_dir() { $SU install -d -m 0755 "$1" && $SU sync "$(dirname -- "$1")"; }

# write_file FILE: replace FILE with standard input, readable by all users. A
# power failure or a full disk leaves the old file or the complete new one, never
# an empty one. The new file has a name of its own until it is complete, so two
# installers never write into the same one.
write_file() {
  _new=$($SU mktemp -- "$1.XXXXXX" </dev/null) || return 1
  $SU tee "$_new" >/dev/null &&
    $SU chmod 0644 "$_new" &&
    $SU sync "$_new" &&
    $SU mv -fT -- "$_new" "$1" &&
    $SU sync "$(dirname -- "$1")" && return 0
  $SU rm -f -- "$_new"
  return 1
}

# quoted TEXT: print TEXT as one word of a command that someone pastes.
quoted() {
  case $1 in
    '' | *[!A-Za-z0-9%+,./:=@_-]*) printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")" ;;
    *) printf '%s' "$1" ;;
  esac
}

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
  make_dir /etc/scuro && printf '%s\n' "$1" | write_file /etc/scuro/installer
}

# setup_unit_settings UID KVM_GID QEMU NFT: write the host-specific values the
# units read: the helper's flags in /etc/scuro/helper.env and the firewall's
# nft path in a drop-in. The units themselves stay the same on every host.
setup_unit_settings() {
  make_dir /etc/scuro && make_dir /etc/systemd/system/scuro-firewall.service.d || return 1
  printf 'SCURO_HELPER_ARGS=-daemon-uid=%s -kvm-gid=%s -qemu=%s\n' "$1" "$2" "$3" |
    write_file /etc/scuro/helper.env || return 1
  printf '[Service]\nExecStart=\nExecStart=%s -f /etc/scuro/firewall.nft\nExecReload=\nExecReload=%s -f /etc/scuro/firewall.nft\nExecStop=\nExecStop=%s delete table inet scuro\n' "$4" "$4" "$4" |
    write_file /etc/systemd/system/scuro-firewall.service.d/nft.conf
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

# used_with_keys KIND: say if this host has a kernel or an image that Scuro
# checked with the keys for KIND, and an installer has recorded the install.
used_with_keys() {
  $SU test -s /etc/scuro/installer || return 1
  case "$1" in
    kernel) set -- /var/lib/scuro/kernels/cpu/current.json /var/lib/scuro/kernels/gpu/current.json ;;
    image) set -- /var/lib/scuro/images/debian ;;
  esac
  for _used; do
    if $SU test -e "$_used" || $SU test -L "$_used"; then return 0; fi
  done
  return 1
}

# check_release_keys KERNEL_PUB IMAGE_PUB: look for a Scuro release key that is
# empty or damaged, and for a key directory that is gone. No kernel or image can
# start then. The key is written again only if the first install did not finish:
# an empty key without /etc/scuro/installer, or a missing directory on a host that
# never used the keys. In any other case root may have removed the
# trust on purpose, so this fails and prints the commands for both ways. Call it
# before setup_owner.
check_release_keys() {
  for _kind in kernel image; do
    case "$_kind" in kernel) _src=$1 ;; image) _src=$2 ;; esac
    _folder=/etc/scuro/$_kind-keys
    _key=$_folder/scuro-release.pub
    # A package that was not written completely can have an empty key too.
    grep -q '^scuro-image-pubkey-v2 ' "$_src" || {
      echo "The Scuro release key $_src is damaged. Install Scuro again from a new download" >&2
      return 1
    }
    if ! $SU test -e "$_folder" && ! $SU test -L "$_folder"; then
      used_with_keys "$_kind" || continue
      _state="$_folder is missing" _trust="sudo install -D" _stop="sudo mkdir -m 0755 $_folder"
    else
      $SU test -e "$_key" || continue
      ! $SU grep -q '^scuro-image-pubkey-v2 ' "$_key" || continue
      if ! $SU test -s "$_key" && ! $SU test -s /etc/scuro/installer; then
        echo "The first install did not finish. Writing the empty $_key again" >&2
        write_file "$_key" < "$_src" || return 1
        continue
      fi
      _state="$_key is empty or damaged" _trust="sudo install" _stop="sudo rm $_key"
    fi
    cat >&2 <<END
$_state, so no $_kind can start
    To trust the Scuro release key again: $_trust -m 0644 $(quoted "$(readlink -f "$_src")") $_key
    To stop trusting it: $_stop
    Then run the same install again
END
    return 1
  done
}

# setup_release_keys KERNEL_PUB IMAGE_PUB: on a fresh host, trust Scuro's
# release keys for kernels and images. An existing publisher directory, even
# an empty one after a key was revoked, is the list of this host and is
# kept, apart from what check_release_keys repairs. Prints each kind it trusted.
setup_release_keys() {
  check_release_keys "$1" "$2" || return 1
  for _kind in kernel image; do
    _dest=/etc/scuro/$_kind-keys
    if $SU test -e "$_dest" || $SU test -L "$_dest"; then
      continue
    fi
    case "$_kind" in kernel) _src=$1 ;; image) _src=$2 ;; esac
    # The directory gets its name only when the key in it is on the disk.
    make_dir /etc/scuro && _folder=$($SU mktemp -d -- "$_dest.XXXXXX") || return 1
    $SU chmod 0755 "$_folder" && $SU sync /etc/scuro &&
      write_file "$_folder/scuro-release.pub" < "$_src" &&
      $SU mv -nT -- "$_folder" "$_dest" &&
      $SU sync /etc/scuro || { $SU rm -rf -- "$_folder"; return 1; }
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
  _saved=/etc/scuro/firewall.json
  if $SU test -f "$_saved" && ! $SU test -s "$_saved"; then
    # An interrupted install of an older version could leave it empty.
    echo "The saved firewall settings were empty. Ports and ranges that were opened before are closed. See scuro firewall show" >&2
    _saved=
  fi
  "$1" firewall -router-uid "$2" -vm-uids "$SCURO_VM_UID_BASE-$SCURO_VM_UID_LAST" \
    -allow-internal "${SCURO_ALLOW_INTERNAL:-}" -allow-host-ports "${SCURO_ALLOW_HOST_PORTS:-}" \
    -peers-enabled="$3" -saved "$_saved" -settings-out "$6/firewall.json" > "$6/firewall.nft" || {
    echo "Could not generate the firewall ruleset" >&2
    return 1
  }
  if [ "$5" -eq 1 ]; then
    $SU "$4" -c -f "$6/firewall.nft" || { echo "nft rejected the generated ruleset (above)" >&2; return 1; }
  fi
  make_dir /etc/scuro || return 1
  if [ "$3" -eq 0 ]; then
    write_file /etc/scuro/peers.disabled </dev/null || return 1
    if [ "$5" -eq 1 ]; then
      for _u in scuro-firewall-refresh.path scuro-firewall-refresh.service; do
        if systemctl is-active --quiet "$_u"; then
          $SU systemctl stop "$_u" || { echo "Could not stop $_u" >&2; return 1; }
        fi
      done
    fi
  fi
  write_file /etc/scuro/firewall.nft < "$6/firewall.nft" &&
    write_file /etc/scuro/firewall.json < "$6/firewall.json"
}

# setup_debian_policy FILE: install the shipped debian policy, readable by
# every allowed user, unless /etc/scuro/policies/debian.json exists. An empty
# file is not a policy and is replaced. Prints "kept" or "installed".
setup_debian_policy() {
  _dest=/etc/scuro/policies/debian.json
  make_dir /etc/scuro/policies || return 1
  if { $SU test -e "$_dest" || $SU test -L "$_dest"; } && ! { $SU test -f "$_dest" && ! $SU test -s "$_dest"; }; then
    echo kept
    return 0
  fi
  write_file "$_dest" < "$1" && echo installed
}

# copy_recipes ROOT DEFAULTS DEST: copy the image recipes that scuro build can use
# without a source directory, their policies and their pinned versions (DEFAULTS) to the
# new directory DEST. Every kind of installation has the same ones. Each directory is named,
# because the install of Ubuntu 26.04 gives -m only to the directories that it is given.
copy_recipes() {
  for _recipe in base workbench; do
    install -d -m 0755 "$3" "$3/images" "$3/images/$_recipe" &&
      install -m 0644 "$1/images/$_recipe/spec.json" "$1/images/$_recipe/workload.json" \
        "$1/images/$_recipe/policy.json" "$3/images/$_recipe/" || return 1
  done
  install -m 0644 "$2" "$3/images/defaults.json"
}

# setup_swtpm_apparmor FILE: swtpm's AppArmor profile (Ubuntu, Debian) only
# lets libvirt use it. Add Scuro's VM directories through the profile's own
# local include, replacing an earlier Scuro block. Returns 0 when done or not
# needed, 2 when the profile could not be reloaded.
setup_swtpm_apparmor() {
  _aa=/etc/apparmor.d/usr.bin.swtpm
  _local=/etc/apparmor.d/local/usr.bin.swtpm
  $SU test -f "$_aa" && $SU grep -q 'local/usr.bin.swtpm' "$_aa" || return 0
  _rules=
  if $SU test -e "$_local"; then
    _rules=$($SU sed '/^# BEGIN scuro/,/^# END scuro/d' "$_local") || return 1
  fi
  _block=$(cat "$1") && make_dir /etc/apparmor.d/local || return 1
  printf '%s\n' ${_rules:+"$_rules"} "$_block" | write_file "$_local" || return 1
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
