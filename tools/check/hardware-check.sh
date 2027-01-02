#!/bin/sh
# Run the hardware flows of the pre-release gate and report pass or fail for each.
#
#   sh tools/check/hardware-check.sh [-install] [-backup] [-host] [-gpu [-card ADDR]]
#
#   -install    run packaging/install.sh from this checkout first
#   -backup     also back up the test VM's vault with its image build, check the
#               backup, remove the vault, restore it, and start the VM again
#               (needs room for one more copy of the vault, and for the image)
#   -host       also check what works for the whole host: the limits for all
#               VMs, the network block, the pause, and a rule that only the
#               running VM has. It needs sudo, no other running VM, and a host
#               without limits. It sets everything back
#   -gpu        also hand one graphics card to Scuro, start the Debian image
#               under the debian-gpu policy with nvidia-smi, and give that card
#               back. Before that, a start must fail cleanly when QEMU
#               cannot open the card. It needs sudo, `scuro gpu setup` done,
#               20 GiB of room for the VM's vault, and `sh
#               packaging/gpu-passwordless.sh on` so that no prompt waits for
#               a password. The desktop on that card stops, so log out of it
#               first and run the check over SSH
#   -card ADDR  the card for -gpu, such as 0000:01:00.0. Without it, the host's
#               only card. The host must be using the card when the check starts
#
# Run it as the normal user, on the host under test, with Scuro and Python 3.
# The script starts VMs under unused names. Scuro returns the identities of the
# VMs it starts and the vaults it creates. Cleanup uses those identities and
# leaves resources in place if it cannot confirm a match. The first start
# installs Debian into the vault, so allow about 15 minutes. The run ends with the removal
# check for the install type: `scuro uninstall -check` for a source or archive
# install, a dry run of the package manager for a package. The exit status is 0
# when every check that ran passed, and 1 when one failed. The report lists the
# host's distribution, kernel and Scuro version for the release records
# (tools/release/README.md).
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
# shellcheck source=../packaging/ui.sh
. "$ROOT/packaging/ui.sh"

usage() { sed -n '2,32p' "$0" | sed 's/^# \{0,1\}//'; }
DO_INSTALL=0 DO_BACKUP=0 DO_GPU=0 DO_HOST=0 CARD=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -install) DO_INSTALL=1 ;;
    -backup) DO_BACKUP=1 ;;
    -host) DO_HOST=1 ;;
    -gpu) DO_GPU=1 ;;
    -card)
      [ "$#" -ge 2 ] || { usage >&2; exit 2; }
      CARD=$2
      shift
      ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
  shift
done
case "$CARD" in
  '') ;;
  [0-9a-f][0-9a-f][0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f].[0-7])
    [ "$DO_GPU" -eq 1 ] || { cli_error "-card needs -gpu"; exit 2; } ;;
  *) cli_error "$CARD is not a PCI address such as 0000:01:00.0"; exit 2 ;;
esac

if [ "$(id -u)" -eq 0 ]; then
  cli_error "Run this check as the normal user that uses Scuro, not as root"
  exit 2
fi

# desktop_on_card: someone is logged in to a desktop on this host, and the card
# to test can show it. The hand-over would close every window of that desktop,
# with the terminal of this check if it runs there. The only card always counts,
# because its monitor can be switched off. A card named with -card counts when
# it has a monitor. A session in the state closing has already logged out.
desktop_on_card() {
  if [ -n "$CARD" ] && list=$(scuro gpu ls 2>/dev/null); then
    printf '%s\n' "$list" | grep "^$CARD" | grep -q ' displays=' || return 1
  fi
  for session in $(loginctl list-sessions --no-legend 2>/dev/null | awk '{ print $1 }'); do
    kind=$(loginctl show-session "$session" -p Class -p Type -p State 2>/dev/null)
    case "$kind" in *State=closing*) continue ;; esac
    case "$kind" in *Class=user*) ;; *) continue ;; esac
    case "$kind" in *Type=wayland*|*Type=x11*) return 0 ;; esac
  done
  return 1
}
if [ "$DO_GPU" -eq 1 ] && desktop_on_card; then
  cli_error "A desktop session is open on this host. The graphics card check would close it, with all its windows"
  cli_hint "Save your work, log out of the desktop, and run this check over SSH. Without -gpu it can run here"
  exit 2
fi

command -v python3 >/dev/null 2>&1 || {
  cli_error "Install Python 3 to read the machine and vault identities"
  exit 2
}

# On some hosts, such as Debian 13, /tmp is in memory and too small for a backup.
WORK=$(mktemp -d "${TMPDIR:-/var/tmp}/scuro-hardware-check.XXXXXX") || exit 1
LOG=$WORK/check.log
REPORT=$WORK/report.txt
: >"$LOG"
N_SKIP=0
FAILED=""
NAMES=""
GPU_TAKEN=0
NODE=""
VM=""
CLONE=""
LIMITED=0
CONTROLLED=0
HELD=0
SUDO_PID=""
GPUVM=""
MARKER=scuro-hardware-check-$$
VM_UP=0
ME=$(id -u)

# run_check DESCRIPTION COMMAND...: one line per check. The output of the
# command goes to the log, and the last lines of a failure go to the screen.
run_check() {
  desc=$1; shift
  printf '== %s\n' "$desc" >>"$LOG"
  "$@" </dev/null >"$WORK/last" 2>&1
  rc=$?
  cat "$WORK/last" >>"$LOG"
  if [ "$rc" -eq 0 ]; then
    ok "$desc"
    return 0
  fi
  failed "$desc"
  return 1
}

failed() {
  bad "$1"
  FAILED="$FAILED
      - $1"
  tail -n 4 "$WORK/last" | sed 's/^/        /'
}

skip() {
  N_SKIP=$((N_SKIP + 1))
  info "Skipped: $*"
}

# wait_for SECONDS DESCRIPTION COMMAND...: poll every 5 seconds, stop at the limit.
wait_for() {
  limit=$1; desc=$2; shift 2
  printf '== %s\n' "$desc" >>"$LOG"
  waited=0
  while :; do
    if "$@" </dev/null >"$WORK/last" 2>&1; then
      cat "$WORK/last" >>"$LOG"
      ok "$desc (${waited}s)"
      return 0
    fi
    [ "$waited" -lt "$limit" ] || break
    sleep 5
    waited=$((waited + 5))
  done
  cat "$WORK/last" >>"$LOG"
  failed "$desc: not within ${limit}s"
  return 1
}

running() {
  vms=$(scuro ps -json) || return 2
  printf '%s\n' "$vms" | grep -Fq "\"name\": \"$1\""
}
stopped() {
  running "$1"
  [ "$?" -eq 1 ]
}
ssh_answers() { scuro ssh -check "$1"; }

# need FLAG DESCRIPTION: skip a check whose earlier step did not pass.
need() {
  [ "$1" = 1 ] && return 0
  skip "$2 (an earlier check failed)"
  return 1
}

# --- what this run owns -----------------------------------------------------
#
# The daemon refuses an occupied name. Only a successful start or restore
# supplies the identity needed for a subsequent deletion.

listed() {
  vms=$(scuro ps -a -json 2>/dev/null) && vaults=$(scuro vault ls -json 2>/dev/null) || return 2
  printf '%s\n%s\n' "$vms" "$vaults" | grep -Fq "\"name\": \"$1\""
}

new_name() {
  i=0
  while [ "$i" -lt 5 ]; do
    n=$1-$(tr -d '-' </proc/sys/kernel/random/uuid | cut -c 1-12)
    listed "$n"
    case $? in
      1) printf '%s\n' "$n"; return 0 ;;
      2) return 1 ;;
    esac
    i=$((i + 1))
  done
  return 1
}

# receipt TYPE NAME FILE: report the identities in an operation's own reply.
receipt() {
  python3 - "$@" "$ME" <<'PY_RECEIPT'
import json, sys

kind, name, source, uid = sys.argv[1:]
try:
    with open(source) as f:
        item = json.load(f)[kind]
    if item["name"] != name or item["owner_uid"] != int(uid):
        raise ValueError("receipt belongs to another resource")
    fields = ("instance", "vault_id") if kind == "vm" else ("id",)
    ids = [item[field] for field in fields]
    if any(not isinstance(value, str) or not value.isascii() or not value.isalnum() for value in ids):
        raise ValueError("invalid identifier")
except (OSError, ValueError, KeyError, TypeError):
    sys.exit("The operation did not return a matching identity")
print(*ids)
PY_RECEIPT
}

start_checked() {
  name=$1; shift
  result=$WORK/start-$name.json
  if ! "$@" >"$result"; then
    echo "Start did not return a receipt for $name. Inspect the name for resources left by the failed start"
    return 1
  fi
  cat "$result"
  ids=$(receipt vm "$name" "$result") || return 1
  instance=${ids%% *}
  vault=${ids#* }
  # A restart can change the VM instance. It must keep the same vault.
  printf '%s\n' "$instance" >"$WORK/instance-$name" || return 1
  case " $NAMES " in *" $name "*) ;; *) NAMES="$NAMES $name" ;; esac
  if [ -e "$WORK/vault-$name" ] && [ "$vault" != "$(cat "$WORK/vault-$name")" ]; then
    echo "$name started with a different vault. The cleanup will leave that vault alone"
    return 1
  fi
  printf '%s\n' "$vault" >"$WORK/vault-$name"
}

stop_started() {
  instance=$(cat "$WORK/instance-$1") || return 1
  [ -n "$instance" ] && scuro stop -instance "$instance" "$1"
}

stop_owned() {
  running "$1"
  case $? in
    0) stop_started "$1" ;;
    1) return 0 ;;
    *) return 1 ;;
  esac
}

stop_all_owned() {
  all=0
  for name in $NAMES; do stop_owned "$name" || all=1; done
  return "$all"
}

# card_with_host: the host drives the card CARD.
card_with_host() {
  scuro gpu ls 2>/dev/null | awk -v a="$CARD" '$1 == a && / state=host( |$)/ { f = 1 } END { exit !f }'
}

# remove_backup: the backup is as large as the vault. Without this, a few runs
# fill the disk. The log and the report stay.
remove_backup() { rm -f "$WORK/vault.scuro-vault" "$WORK/vault.scuro-vault.image" "$WORK"/.scuro-vault-backup-*; }

# host_back: undo what the checks of the whole host changed.
host_back() {
  back=0
  if [ "$HELD" -eq 1 ]; then
    if sudo -n chattr -i "$SAVED/$VM.json"; then HELD=0; else
      echo "Run: sudo chattr -i $SAVED/$VM.json"
      back=1
    fi
  fi
  if [ "$LIMITED" -eq 1 ]; then
    if scuro limits clear; then LIMITED=0; else
      echo "Run: scuro limits clear"
      back=1
    fi
  fi
  if [ "$CONTROLLED" -eq 1 ]; then
    if scuro control vms resume -y && scuro control network restore -y; then CONTROLLED=0; else
      echo "Run: scuro control vms resume, then scuro control network restore"
      back=1
    fi
  fi
  [ -z "$SUDO_PID" ] || kill "$SUDO_PID" 2>/dev/null
  SUDO_PID=""
  return "$back"
}

cleanup() {
  trap - EXIT INT TERM HUP
  left=0
  [ -z "$NODE" ] || free_node || left=1
  remove_backup || left=1
  host_back || left=1
  for name in $NAMES; do
    if ! stop_owned "$name"; then
      echo "Could not stop the recorded instance of $name. Retained its resources"
      left=1
      continue
    fi
    if [ "$name" = "$VM" ]; then
      if ! instance=$(cat "$WORK/instance-$name") || [ -z "$instance" ] ||
         ! scuro rm -y -instance "$instance" "$name"; then
        echo "Could not remove the recorded definition of $name. Retained its vault"
        left=1
        continue
      fi
    fi
    if [ -e "$WORK/vault-$name" ]; then
      if ! id=$(cat "$WORK/vault-$name") || [ -z "$id" ] || ! scuro vault rm -y -id "$id" "$name"; then
        echo "Could not remove the recorded vault of $name"
        left=1
      fi
    fi
  done
  if [ -e "$WORK/definition-$CLONE" ] && ! scuro rm -y -definition "$(cat "$WORK/definition-$CLONE")" "$CLONE"; then
    echo "Could not remove the copy $CLONE"
    left=1
  fi
  rm -f "$WORK/definition-$CLONE"
  if [ "$GPU_TAKEN" -eq 1 ] && ! scuro gpu give "$CARD"; then
    echo "The card $CARD is still with Scuro. Give it back with scuro gpu give $CARD"
    left=1
  fi
  return "$left"
}
trap 'cleanup; exit 130' INT TERM HUP
trap cleanup EXIT

# --- the checks ------------------------------------------------------------

t_version() { scuro version; }
t_doctor() { scuro doctor; }
t_images() { scuro image ls | grep -qw debian; }
t_kernel() { scuro kernel ls; }
t_name() {
  VM=$(new_name hwcheck) || { echo "No free name, or the VM and vault lists cannot be read"; return 1; }
  echo "Name $VM"
}
t_policy_copy() {
  src=/etc/scuro/policies/debian.json
  [ -f "$src" ] || src=$ROOT/images/debian/policy.json
  sed "s/^\\([[:space:]]*\"name\":[[:space:]]*\\)\"debian\",/\\1\"$VM\",/" "$src" >"$WORK/policy.json" &&
    grep -Fq "\"name\": \"$VM\"" "$WORK/policy.json" &&
    scuro policy show "$WORK/policy.json"
}
t_run() { start_checked "$VM" scuro create -json -start -hostname "$VM" -from "$WORK/policy.json" -image debian "$VM"; }
t_not_root() {
  uid=$(scuro ssh "$VM" id -u) || return 1
  printf 'uid %s\n' "$uid"
  [ "$uid" != 0 ] && [ -n "$uid" ]
}
t_attest() { scuro attest "$VM"; }

# connect_reply HOST: the first reply line of the VM's proxy to a CONNECT.
connect_reply() {
  scuro ssh "$VM" bash -s <<EOF
exec 3<>/dev/tcp/127.0.0.1/3128 || exit 1
printf 'CONNECT $1:443 HTTP/1.1\r\nHost: $1:443\r\n\r\n' >&3
IFS= read -r -t 10 reply <&3 && printf '%s\n' "\$reply"
EOF
}
# The policy checks use one destination throughout: refused before the live
# change, opened while the wider policy applies, and refused again after it.
DEST=example.org
t_denied() {
  reply=$(connect_reply "$DEST") || return 1
  printf 'reply: %s\n' "$reply"
  case "$reply" in 'HTTP/1.1 403 '*) return 0 ;; esac
  return 1
}
t_denied_recorded() { scuro info "$VM" | grep -Fq "$DEST"; }
t_allowed_now() {
  reply=$(connect_reply "$DEST") || return 1
  printf 'reply: %s\n' "$reply"
  case "$reply" in 'HTTP/1.1 200 '*) return 0 ;; esac
  return 1
}
t_cp_out() {
  scuro ssh "$VM" "printf '%s\\n' pear apple pear | sort | uniq -c > /tmp/result.txt" &&
    scuro cp "$VM:/tmp/result.txt" "$WORK/result.txt" &&
    [ "$(wc -l <"$WORK/result.txt")" -eq 2 ] &&
    grep -q '2 pear' "$WORK/result.txt"
}
t_cp_in() {
  printf '%s\n' "$MARKER" >"$WORK/in.txt" &&
    scuro cp "$WORK/in.txt" "$VM:/tmp/in.txt" &&
    [ "$(scuro ssh "$VM" cat /tmp/in.txt)" = "$MARKER" ]
}
t_policy_wider() {
  # Add one read-only destination to the running VM's rules.
  sed 's/^\([[:space:]]*\){ "host": "snapshot.debian.org", "ports": \[443\], "access": "read_only" }/&,\
\1{ "host": "'"$DEST"'", "ports": [443], "access": "read_only" }/' \
    "$WORK/policy.json" >"$WORK/policy-wider.json" &&
    grep -Fq "\"host\": \"$DEST\"" "$WORK/policy-wider.json" &&
    scuro policy apply -dry-run "$VM" "$WORK/policy-wider.json" &&
    scuro policy apply -y "$VM" "$WORK/policy-wider.json"
}
t_policy_back() { scuro policy apply -y "$VM" "$WORK/policy.json"; }
t_marker_write() { scuro ssh "$VM" "printf '%s' '$MARKER' > hardware-check-marker && sync"; }
t_marker_read() {
  out=$(scuro ssh "$VM" cat hardware-check-marker) || return 1
  [ "$out" = "$MARKER" ]
}
t_vault_show() { scuro vault show "$VM"; }
t_stop() { stop_started "$VM"; }
t_start() {
  instance=$(cat "$WORK/instance-$VM") || return 1
  [ -n "$instance" ] || return 1
  start_checked "$VM" scuro start -json -instance "$instance" "$VM"
}
t_keygen() { scuro vault keygen -dir "$WORK/keys"; }
t_backup() { scuro vault backup -with-image -recipient-file "$WORK/keys/recipient.pub" -o "$WORK/vault.scuro-vault" "$VM" && [ -s "$WORK/vault.scuro-vault.image" ]; }
t_backup_verify() { scuro vault verify -identity "$WORK/keys/identity.key" "$WORK/vault.scuro-vault"; }
t_vault_rm() {
  id=$(cat "$WORK/vault-$VM") || return 1
  [ -n "$id" ] || return 1
  scuro vault rm -y -id "$id" "$VM" && rm -f "$WORK/vault-$VM"
}
t_restore() {
  result=$WORK/restore-$VM.json
  scuro vault restore -json -identity "$WORK/keys/identity.key" "$VM" "$WORK/vault.scuro-vault" >"$result" || return 1
  id=$(receipt vault "$VM" "$result") || return 1
  printf '%s\n' "$id" >"$WORK/vault-$VM" || return 1
  scuro vault image "$VM" "$WORK/vault.scuro-vault.image" && remove_backup
}

# json_true EXPRESSION FILE: the Python EXPRESSION is true for the reply d.
json_true() {
  python3 - "$1" "$2" <<'PY_JSON'
import json, sys

with open(sys.argv[2]) as f:
    d = json.load(f)
print(json.dumps(d))
sys.exit(0 if eval(sys.argv[1], {"d": d}) else 1)
PY_JSON
}

# t_activity KIND HOST: the network activity has HOST with this result.
t_activity() {
  scuro net activity -json "$VM" >"$WORK/activity.json" &&
    json_true "any(e['host'] == '$2' and e['port'] == 443 and e['kind'] == '$1' for e in d['entries'])" "$WORK/activity.json"
}

# One read-only rule. Without a terminal and without -y, nothing may change.
t_read_asks() {
  if scuro policy apply -allow-read "$DEST:443" "$VM"; then
    echo "The rule was added without a question"
    return 1
  fi
  echo "Refused without a confirmation, as expected"
}
t_read_add() { scuro policy apply -y -allow-read "$DEST:443" "$VM"; }
# With the rule in both policies, there is nothing left to add.
t_read_both() {
  if out=$(scuro policy apply -dry-run -allow-read "$DEST:443" "$VM" 2>&1); then
    printf '%s\n' "$out"
    return 1
  fi
  printf '%s\n' "$out"
  printf '%s\n' "$out" | grep -Fq "may already read"
}

# A copy of the VM, saved exactly as its preview showed it.
t_clone() {
  CLONE=$(new_name hwcheck-copy) || { CLONE=""; echo "No free name"; return 1; }
  scuro clone -dry-run -json -hostname "$CLONE" "@$VM" "$CLONE" >"$WORK/clone.json" || return 1
  json_true "d['dry_run'] and d['name'] == '$CLONE' and d['source'] == '$VM'" "$WORK/clone.json" || return 1
  if listed "$CLONE"; then
    echo "The preview saved the copy"
    return 1
  fi
  definition=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["source_definition"])' "$WORK/clone.json") &&
    base=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["base"])' "$WORK/clone.json") || return 1
  if scuro clone -definition "$definition" -hostname "$CLONE" -base "$(printf '%064d' 0)" "@$VM" "$CLONE"; then
    echo "A copy with another base was saved"
    return 1
  fi
  scuro clone -json -definition "$definition" -hostname "$CLONE" -base "$base" "@$VM" "$CLONE" >"$WORK/clone.json" || return 1
  python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["definition"])' "$WORK/clone.json" >"$WORK/definition-$CLONE"
}

# The checks of the whole host (-host).
SAVED=/var/lib/scuro-daemon
t_host_ready() {
  scuro limits show -json >"$WORK/limits.json" || return 1
  json_true "d['vcpu_limit'] == 0 and d['memory_mib_limit'] == 0 and d['vms'] == 1" "$WORK/limits.json" ||
    { echo "Another VM runs, or this host has limits"; return 1; }
  scuro control status -json >"$WORK/control.json" || return 1
  json_true "not (d['network'] or d['vms'] or d['host_network'] or d['host_vms'])" "$WORK/control.json" ||
    { echo "Networking is blocked or VMs are paused already"; return 1; }
  sudo -n test -f "$SAVED/$VM.json"
}
# With a file that cannot be replaced, the service changes the live rules only.
t_live_only() {
  sudo -n chattr +i "$SAVED/$VM.json" || return 1
  HELD=1
  t_read_add
  rc=$?
  sudo -n chattr -i "$SAVED/$VM.json" && HELD=0 || return 1
  [ "$rc" -eq 0 ] || return 0
  echo "The change was reported as saved"
  return 1
}
t_saved_named() {
  scuro policy apply -dry-run -json -allow-read "$DEST:443" "$VM" >"$WORK/read.json" &&
    json_true "not d.get('changes') and d['saved_differs'] and any('$DEST' in c for c in d['saved_changes'])" "$WORK/read.json"
}
t_block() { CONTROLLED=1; scuro control network block -y; }
t_restore_network() { scuro control network restore -y && CONTROLLED=0; }
# The block also ends ssh to the VM. So the VM tries the destination by itself
# during the block, and the answer is read after it.
t_try_later() {
  scuro ssh "$VM" bash -s <<EOF
rm -f /tmp/during-block
(
  sleep 10
  reply="no reply"
  if exec 3<>/dev/tcp/127.0.0.1/3128; then
    printf 'CONNECT $DEST:443 HTTP/1.1\r\nHost: $DEST:443\r\n\r\n' >&3
    IFS= read -r -t 10 reply <&3 || reply="no reply"
  fi
  printf '%s\n' "\$reply" >/tmp/during-block
) </dev/null >/dev/null 2>&1 &
EOF
}
t_ssh_blocked() {
  sleep 25
  if out=$(scuro ssh "$VM" true 2>&1); then
    echo "ssh still works"
    return 1
  fi
  printf '%s\n' "$out"
  printf '%s\n' "$out" | grep -Fq "blocked for all VMs"
}
t_was_blocked() {
  reply=$(scuro ssh "$VM" cat /tmp/during-block) || return 1
  printf 'reply: %s\n' "$reply"
  case "$reply" in ""|'HTTP/1.1 200 '*) return 1 ;; esac
}
t_block_one() { scuro control network block -y "$VM"; }
t_one_blocked() {
  reply=$(connect_reply "$DEST")
  printf 'reply: %s\n' "$reply"
  case "$reply" in 'HTTP/1.1 200 '*) echo "The destination opened"; return 1 ;; esac
  if out=$(scuro forward check "$VM" 22 2>&1); then
    echo "A forward still works"
    return 1
  fi
  printf '%s\n' "$out"
  printf '%s\n' "$out" | grep -Fq "network of $VM is blocked"
}
t_restore_one() { scuro control network restore -y "$VM"; }
t_pause() { CONTROLLED=1; scuro control vms pause -y; }
t_resume() { scuro control vms resume -y && CONTROLLED=0; }
t_pause_one() { scuro pause "$VM"; }
t_resume_one() { scuro resume "$VM"; }
t_paused_counts() {
  scuro limits show -json >"$WORK/limits.json" || return 1
  json_true "d['vms'] == 1 and d['vcpus_allocated'] > 0" "$WORK/limits.json" || return 1
  vcpus=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["vcpus_allocated"])' "$WORK/limits.json") || return 1
  LIMITED=1
  scuro limits set -vcpus "$vcpus"
}
# start_refused TEXT: the copy does not start, for this reason.
start_refused() {
  if start_checked "$CLONE" scuro start -json "$CLONE" >"$WORK/refused" 2>&1; then
    cat "$WORK/refused"
    echo "The copy started"
    return 1
  fi
  cat "$WORK/refused"
  grep -Fiq "$1" "$WORK/refused"
}
t_over_limit() { start_refused "over the limits of this host"; }
t_damaged_limits() {
  printf 'null\n' | sudo -n tee /etc/scuro/limits.json >/dev/null &&
    start_refused "no VM can start"
}
t_limits_clear() {
  scuro limits clear && LIMITED=0
  scuro limits show -json >"$WORK/limits.json" && json_true "d['vcpu_limit'] == 0" "$WORK/limits.json"
}

t_uninstall_check() { scuro uninstall -check; }

# package_install: scuro came from a distribution package. The package manager
# removes it, and scuro uninstall refuses there.
package_install() {
  p=$(command -v scuro) && [ "$(readlink -f "$p")" = /usr/bin/scuro ] && [ -d /usr/libexec/scuro ]
}

# t_package_removal: a dry run of the package manager removes scuro and no
# other package. None of these needs root.
t_package_removal() {
  if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W scuro >/dev/null 2>&1; then
    out=$(LC_ALL=C apt-get -s remove scuro) || return 1
    printf '%s\n' "$out"
    [ "$(printf '%s\n' "$out" | awk '$1 == "Remv" { print $2 }')" = scuro ]
  elif command -v rpm >/dev/null 2>&1 && rpm -q scuro >/dev/null 2>&1; then
    # rpm -e --test needs root. The removal is clean when nothing requires scuro.
    out=$(LC_ALL=C rpm -q --whatrequires scuro 2>&1)
    printf '%s\n' "$out"
    [ "$out" = "no package requires scuro" ]
  elif command -v pacman >/dev/null 2>&1 && pacman -Q scuro >/dev/null 2>&1; then
    out=$(LC_ALL=C pacman -R --print --print-format %n scuro) || return 1
    printf '%s\n' "$out"
    [ "$out" = scuro ]
  else
    echo "No package manager lists a scuro package"
    return 1
  fi
}

# t_gpu_idle: the GPU check of the package's removal script, which refuses
# while a card is with Scuro or reserved.
# shellcheck source=../packaging/host-setup.sh
t_gpu_idle() { (. /usr/libexec/scuro/host-setup.sh && check_gpu_idle /etc/systemd/system); }

# t_gpu_card: the card named with -card, or else the host's only card. The
# host must be using it. Into a pipe, scuro gpu ls prints one line per card.
t_gpu_card() {
  list=$(scuro gpu ls) || return 1
  printf '%s\n' "$list"
  if [ -z "$CARD" ]; then
    host=$(printf '%s\n' "$list" | awk '/ state=host( |$)/ { print $1 }')
    case "$host" in
      '') echo "The host is using no supported GPU"; return 1 ;;
      *[!0-9a-f:.]*) echo "The host is using several cards. Name one with -card ADDR"; return 1 ;;
    esac
    CARD=$host
  fi
  card_with_host || { echo "The host is not using $CARD"; return 1; }
  echo "Card $CARD"
}
t_gpu_name() {
  GPUVM=$(new_name hwcheck-gpu) || { echo "No free name, or the VM and vault lists cannot be read"; return 1; }
  echo "Name $GPUVM"
}
t_gpu_take() { scuro gpu take -y "$CARD"; }
t_gpu_policy() {
  # scuro gpu setup writes the policy to the user's directory. The copy names
  # the card this run takes, so the VM cannot get another one.
  src=${XDG_CONFIG_HOME:-$HOME/.config}/scuro/policies/debian-gpu.json
  [ -f "$src" ] || src=/etc/scuro/policies/debian-gpu.json
  [ -f "$src" ] || { echo "No debian-gpu policy found. Run scuro gpu setup first"; return 1; }
  sed -e "s/^\\([[:space:]]*\"name\":[[:space:]]*\\)\"debian-gpu\",/\\1\"$GPUVM\",/" \
    -e "s/\"card\":[[:space:]]*\"[^\"]*\"/\"card\": \"$CARD\"/" "$src" >"$WORK/gpu-policy.json" &&
    grep -Fq "\"name\": \"$GPUVM\"" "$WORK/gpu-policy.json" || return 1
  grep -Fq "\"card\": \"$CARD\"" "$WORK/gpu-policy.json" ||
    { echo "The debian-gpu policy does not choose its card with \"card\""; return 1; }
}
# t_gpu_fail: a file in place of the card's device node ends QEMU while the VM has
# the card. The start must fail with the reason and leave nothing. The checks after
# this one need the card. A card that is always with VMs has its node already.
t_gpu_fail() {
  group=$(readlink "/sys/bus/pci/devices/$CARD/iommu_group") || return 1
  NODE=/dev/vfio/${group##*/}
  free_node || return 1
  if [ -e "$NODE" ]; then
    echo "$NODE exists before the start, so this is not checked"
    return 0
  fi
  sudo -n touch "$NODE" || return 1
  started=0
  t_gpu_run >"$WORK/failed-start" 2>&1 && started=1
  cat "$WORK/failed-start"
  free_node || return 1
  [ "$started" -eq 0 ] || { echo "The VM started without the card"; return 1; }
  grep -Fq "QEMU could not start" "$WORK/failed-start" || { echo "The start did not fail in QEMU"; return 1; }
  listed "$GPUVM"
  [ "$?" -eq 1 ] || { echo "The failed start left a VM or a vault"; return 1; }
}
# free_node: remove the file of t_gpu_fail, also one of an earlier run. A device
# node is no regular file and stays.
free_node() { [ ! -f "$NODE" ] || sudo -n rm -f "$NODE"; }
t_gpu_run() { start_checked "$GPUVM" scuro create -json -start -forget-on-stop -hostname "$GPUVM" -from "$WORK/gpu-policy.json" -image debian "$GPUVM"; }
t_smi() { scuro ssh "$GPUVM" nvidia-smi -L | grep -q GPU; }
t_gpu_stop() { stop_started "$GPUVM"; }
t_gpu_give() { scuro gpu give "$CARD"; }

# --- the run ---------------------------------------------------------------

if [ "$DO_INSTALL" -eq 1 ]; then
  step "Install"
  if sh "$ROOT/packaging/install.sh"; then
    ok "Installed from this checkout"
  else
    cli_error "The installer failed"
    exit 1
  fi
fi

if ! command -v scuro >/dev/null 2>&1; then
  cli_error "scuro is not installed on this host"
  cli_hint "Install it first, or run this script with -install from a checkout"
  exit 2
fi

if [ "$DO_HOST" -eq 1 ] || [ "$DO_GPU" -eq 1 ]; then
  sudo -v || exit 2
  # The first start can take longer than sudo remembers the password.
  while sleep 60; do sudo -n -v || exit; done </dev/null >/dev/null 2>&1 &
  SUDO_PID=$!
fi

step "Host"
run_check "Scuro reports its version" t_version
run_check "Doctor finds no missing requirement" t_doctor
run_check "The kernels verify" t_kernel
run_check "The Debian image is installed" t_images

step "First start"
if run_check "A name that no VM or vault uses" t_name &&
  run_check "A policy copy under that name" t_policy_copy; then
  run_check "The Debian VM starts" t_run
  rc=$?

  if [ "$rc" -eq 0 ]; then
    wait_for 900 "ssh answers in the VM" ssh_answers "$VM" && VM_UP=1
  fi
else
  skip "The Debian VM (no name or policy copy)"
fi

step "Inside the VM"
if need "$VM_UP" "The VM checks"; then
  run_check "The login user is not root" t_not_root
  run_check "The boot attests" t_attest
  run_check "A destination outside the policy is refused" t_denied
  run_check "The router records the refusal" t_denied_recorded
  run_check "Copy from the VM to the host" t_cp_out
  run_check "Copy from the host into the VM" t_cp_in
fi

step "Live policy change"
if need "$VM_UP" "The policy change"; then
  if run_check "A wider policy applies to the running VM" t_policy_wider; then
    run_check "The same destination now opens" t_allowed_now
  fi
  run_check "The original policy applies again" t_policy_back
  run_check "The same destination is refused again" t_denied
  run_check "The network activity has the refusal" t_activity refused "$DEST"
  # A read-only site counts as opened when TLS works. The first start of the
  # VM did that with this one. connect_reply ends before TLS.
  run_check "The network activity has the opened connection" t_activity opened deb.debian.org
fi

HOST_READY=0
if [ "$DO_HOST" -eq 1 ]; then
  step "Checks of the whole host"
  if need "$VM_UP" "The checks of the whole host" && run_check "No other VM runs, and no limits or blocks are set" t_host_ready; then
    HOST_READY=1
    run_check "A rule that cannot be saved is for the running VM only" t_live_only
    run_check "The destination opens in the running VM" t_allowed_now
    run_check "The preview names the access for the next start" t_saved_named
  fi
fi

step "One read-only rule"
if need "$VM_UP" "The rule"; then
  run_check "The rule needs a confirmation" t_read_asks
  run_check "The rule is added" t_read_add
  run_check "The running VM and its next start have the rule" t_read_both
  run_check "The destination opens" t_allowed_now
fi

step "Copy of the VM"
CLONED=0
if need "$VM_UP" "The copy"; then
  run_check "A copy is saved as its preview showed it" t_clone && CLONED=1
fi

if [ "$HOST_READY" -eq 1 ]; then
  step "Block, pause and limits"
  run_check "The VM will try the destination during the block" t_try_later
  run_check "Networking is blocked" t_block
  run_check "The block also ends ssh to the VM" t_ssh_blocked
  run_check "Networking is restored" t_restore_network
  run_check "The destination did not open during the block" t_was_blocked
  wait_for 30 "The destination opens again" t_allowed_now
  run_check "The network of this VM alone is blocked" t_block_one
  run_check "ssh still works during this block" scuro ssh "$VM" true
  run_check "The destination and a forward are refused" t_one_blocked
  run_check "The network of this VM is restored" t_restore_one
  wait_for 30 "The destination opens after this block" t_allowed_now
  run_check "All VMs are paused" t_pause
  run_check "All VMs run again" t_resume
  wait_for 60 "The destination opens after the pause" t_allowed_now
  run_check "The VM is paused" t_pause_one
  run_check "The paused VM counts for the limits" t_paused_counts
  if need "$CLONED" "The refused starts"; then
    run_check "A start over the limit is refused" t_over_limit
    run_check "A damaged limits file refuses each start" t_damaged_limits
  fi
  run_check "The limits are removed" t_limits_clear
  run_check "The VM runs again" t_resume_one
  wait_for 60 "ssh answers after the pause" ssh_answers "$VM"
  run_check "The host is as before" host_back
fi

step "Vault across a restart"
if need "$VM_UP" "The vault checks"; then
  run_check "Write a file to the vault" t_marker_write
  run_check "The vault shows its protection" t_vault_show
  VM_UP=0
  if run_check "The VM stops cleanly" t_stop && wait_for 120 "The VM is gone from the list" stopped "$VM"; then
    run_check "The VM starts again" t_start
    rc=$?

    if [ "$rc" -eq 0 ]; then
      wait_for 600 "ssh answers after the restart" ssh_answers "$VM" && VM_UP=1
    fi
  fi
  if need "$VM_UP" "The file check"; then
    run_check "The file is still in the vault" t_marker_read
    run_check "The read-only rule is there after the restart" t_allowed_now
  fi
fi

if [ "$DO_BACKUP" -eq 1 ]; then
  step "Vault backup and restore"
  if need "$VM_UP" "The backup"; then
    VM_UP=0
    if run_check "The VM stops for the backup" t_stop &&
      wait_for 120 "The VM is gone from the list" stopped "$VM" &&
      run_check "A recovery key pair" t_keygen &&
      run_check "The vault backs up" t_backup &&
      run_check "The backup verifies" t_backup_verify &&
      run_check "The vault is removed" t_vault_rm &&
      run_check "The backup restores as a vault" t_restore; then
      run_check "The VM starts on the restored vault" t_start
      rc=$?

      if [ "$rc" -eq 0 ]; then
        wait_for 600 "ssh answers on the restored vault" ssh_answers "$VM" && VM_UP=1
      fi
    fi
    if need "$VM_UP" "The restored file check"; then
      run_check "The file is in the restored vault" t_marker_read
    fi
  fi
fi

if [ "$DO_GPU" -eq 1 ]; then
  step "Graphics card"
  # The first VM has done its work. Stop it so that the GPU VM has the memory.
  if [ -n "$VM" ] && running "$VM"; then
    t_stop </dev/null >>"$LOG" 2>&1 && wait_for 120 "The first VM is gone from the list" stopped "$VM"
  fi
  if run_check "The host is using the card to test" t_gpu_card &&
    run_check "A name that no VM or vault uses" t_gpu_name &&
    run_check "The debian-gpu policy is installed" t_gpu_policy; then
    if run_check "The card is handed to Scuro" t_gpu_take; then
      GPU_TAKEN=1
      run_check "A start that fails with the card gives the reason" t_gpu_fail
      if [ -e "$WORK/instance-$GPUVM" ]; then
        # The start that had to fail made a VM. Stop it, so that the next one can start.
        t_gpu_stop </dev/null >>"$LOG" 2>&1 && wait_for 120 "The unexpected VM is gone from the list" stopped "$GPUVM"
      fi
      run_check "The debian-gpu VM starts" t_gpu_run
      rc=$?

      if [ "$rc" -eq 0 ] && wait_for 900 "ssh answers in the GPU VM" ssh_answers "$GPUVM"; then
        run_check "nvidia-smi sees the card in the VM" t_smi
      fi
      if running "$GPUVM"; then
        run_check "The GPU VM stops" t_gpu_stop
        wait_for 120 "The GPU VM is gone from the list" stopped "$GPUVM"
      fi
      if run_check "The card is given back" t_gpu_give; then
        GPU_TAKEN=0
        wait_for 30 "The host is using the card again" card_with_host
      fi
    elif ! card_with_host; then
      cli_warn "The hand-over failed, and the host no longer lists $CARD as its own. Check: scuro gpu ls"
    fi
  fi
fi

step "Removal check"
# The VMs of this run must be gone first, and so must any VM that belongs to
# someone else, because the removal refuses while a VM runs.
if [ -n "$NAMES" ]; then
  run_check "This run's VMs are stopped" stop_all_owned
fi
if ! current_vms=$(scuro ps); then
  printf '%s\n' "Could not read the VM list" >"$WORK/last"
  failed "The VM list is available for the removal check"
elif [ -n "$current_vms" ]; then
  skip "The removal check (other VMs are running)"
elif package_install; then
  run_check "The package manager would remove Scuro alone" t_package_removal
  run_check "No card is with Scuro or reserved" t_gpu_idle
else
  run_check "The uninstall check passes with no VM running" t_uninstall_check
fi

if [ -n "$NAMES" ] || [ "$GPU_TAKEN" -eq 1 ]; then
  run_check "The recorded test resources are cleaned up" cleanup
fi

# --- the report ------------------------------------------------------------

PASSED=$N_OK
{
  printf 'Hardware check of Scuro\n'
  printf '  Host     %s\n' "$(sed -n 's/^PRETTY_NAME="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' /etc/os-release 2>/dev/null | head -n 1)"
  printf '  Kernel   %s\n' "$(uname -r)"
  printf '  Scuro    %s\n' "$(scuro version 2>/dev/null | head -n 1)"
  printf '  Result   %d passed, %d failed, %d skipped\n' "$PASSED" "$N_BAD" "$N_SKIP"
  if [ -n "$FAILED" ]; then printf '  Failed%s\n' "$FAILED"; fi
  printf '\nscuro kernel ls\n'
  scuro kernel ls 2>&1 | sed 's/^/  /'
} >"$REPORT"

printf '\n'
if [ "$N_BAD" -eq 0 ]; then
  cli_ok "Hardware check passed"
else
  cli_error "Hardware check failed"
fi
cli_rows "Checks" "$PASSED passed, $N_BAD failed, $N_SKIP skipped" "Log" "$LOG" "Report" "$REPORT"
[ -z "$FAILED" ] || printf '    Failed:%s\n' "$FAILED"
[ "$N_BAD" -eq 0 ]
