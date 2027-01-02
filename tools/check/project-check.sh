#!/bin/sh
# Check the project commands on this host and report pass or fail for each.
#
#   sh tools/check/project-check.sh [-image IMAGE] [-no-vms]
#
#   -image IMAGE  the installed image for the test VMs (default: debian)
#   -no-vms       check only the policy-file projects, and save no VM
#
# Run it as the normal user, on a host with Scuro and Python 3. Part one works
# on policy files in a temporary directory and needs no VM. Part two follows the
# order a user does: create a project, create VMs in it, connect them. It saves
# the VMs without starting them, so it needs no internet access, makes no vault
# and takes about a minute. Every name starts with a random prefix. The cleanup
# removes only the VMs and projects that this run created. The exit status is 0
# when every check that ran passed, and 1 when one failed.
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
# shellcheck source=../packaging/ui.sh
. "$ROOT/packaging/ui.sh"

usage() { sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; }
IMAGE=debian DO_VMS=1
while [ "$#" -gt 0 ]; do
  case "$1" in
    -image)
      [ "$#" -ge 2 ] || { usage >&2; exit 2; }
      IMAGE=$2
      shift
      ;;
    -no-vms) DO_VMS=0 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
  shift
done

case "$IMAGE" in
  ''|*[!a-z0-9-]*) cli_error "$IMAGE is not an image name"; exit 2 ;;
esac
if [ "$(id -u)" -eq 0 ]; then
  cli_error "Run this check as the normal user that uses Scuro, not as root"
  exit 2
fi
for tool in scuro python3; do
  command -v "$tool" >/dev/null 2>&1 || { cli_error "$tool is not installed"; exit 2; }
done

WORK=$(mktemp -d "${TMPDIR:-/tmp}/scuro-project-check.XXXXXX") || exit 1
LOG=$WORK/check.log
: >"$LOG"
N_SKIP=0
FAILED=""
P=pc$(tr -d '-' </proc/sys/kernel/random/uuid | cut -c 1-8)
PROJECTS_DIR=${XDG_CONFIG_HOME:-$HOME/.config}/scuro/projects
MADE_VMS=""
MADE_PROJECTS=""

# run_check DESCRIPTION COMMAND...: one line per check. The output of the
# command goes to the log, and the last lines of a failure go to the screen.
run_check() {
  desc=$1; shift
  printf '\n== %s\n' "$desc" >>"$LOG"
  "$@" </dev/null >"$WORK/last" 2>&1
  rc=$?
  cat "$WORK/last" >>"$LOG"
  if [ "$rc" -eq 0 ]; then
    ok "$desc"
    return 0
  fi
  bad "$desc"
  FAILED="$FAILED
      - $desc"
  tail -n 6 "$WORK/last" | sed 's/^/        /'
  return 1
}

skip() {
  N_SKIP=$((N_SKIP + 1))
  info "Skipped: $*"
}

# status WANT COMMAND...: run the command and pass when it exits with WANT.
status() {
  want=$1; shift
  "$@"
  rc=$?
  [ "$rc" -eq "$want" ] && return 0
  echo "Exit status $rc, expected $want"
  return 1
}

# says TEXT COMMAND...: run the command and pass when its output has TEXT.
# The exit status of the command does not matter.
says() {
  text=$1; shift
  "$@" >"$WORK/says" 2>&1
  cat "$WORK/says"
  grep -Fq -- "$text" "$WORK/says" && return 0
  echo "The output does not contain: $text"
  return 1
}

# checked COMMAND...: pass when the command works and the project check that
# it prints passes.
checked() {
  "$@" >"$WORK/says" 2>&1
  rc=$?
  cat "$WORK/says"
  [ "$rc" -eq 0 ] && grep -Eq '^ +Check +Pass$' "$WORK/says" && return 0
  echo "The command failed or the project check does not pass"
  return 1
}

# jtest FILE EXPRESSION: pass when the Python EXPRESSION is true for the JSON
# document in FILE, read as d. Each EXPRESSION is a fixed string in this
# script, with only this run's prefix and image name put in; none comes from
# the files that are read.
jtest() {
  python3 - "$1" "$2" <<'PY'
import json, sys

with open(sys.argv[1]) as f:
    d = json.load(f)
ok = eval(sys.argv[2], {"d": d, "any": any, "all": all, "len": len, "sorted": sorted})
if not ok:
    print("Not true for", sys.argv[1] + ":", sys.argv[2])
    sys.exit(1)
PY
}

# json FILE COMMAND...: save the command's standard output in FILE.
json() {
  out=$1; shift
  "$@" >"$out"
  rc=$?
  cat "$out"
  return "$rc"
}

# mkpol FILE NAME NETWORK [BASE]: write a policy. BASE is a policy file whose
# fields are kept, except the name and the listen, route and egress rules.
mkpol() {
  python3 - "$@" <<'PY'
import json, sys

out, name, net = sys.argv[1:4]
if len(sys.argv) > 4:
    with open(sys.argv[4]) as f:
        p = json.load(f)
else:
    p = {"version": 1, "image": {"min_tier": "native"}, "resources": {"vcpus": 1, "memory_mib": 512}, "gpu": {"mode": "none"}}
keep = {k: v for k, v in p.get("network", {}).items() if k not in ("listen", "routes", "remote", "egress", "host_exec")}
keep.update(json.loads(net))
p["name"] = name
p["network"] = keep
with open(out, "w") as f:
    json.dump(p, f, indent=2)
    f.write("\n")
PY
}

same_file() { cmp -s "$1" "$2" || { echo "$2 changed"; return 1; }; }
no_file() { [ ! -e "$1" ] || { echo "$1 exists"; return 1; }; }

cleanup() {
  trap - EXIT INT TERM
  left=0
  for name in $MADE_VMS; do
    if ! scuro rm -y "$name" >>"$LOG" 2>&1; then
      echo "Could not remove the test VM $name"
      left=1
    fi
  done
  for name in $MADE_PROJECTS; do
    case $name in "$P"-*) ;; *) continue ;; esac
    dir=$PROJECTS_DIR/$name
    [ -d "$dir" ] || continue
    if ! rm -rf -- "$dir"; then
      echo "Could not remove the test project $dir"
      left=1
    fi
  done
  return "$left"
}
trap 'cleanup; exit 130' INT TERM
trap cleanup EXIT

# --- part one: a directory of policy files ------------------------------------
#
# api listens on 8080 for web and calls db on 5432. db listens on 5432 for
# api. web calls api on 8080. api also calls gpu on the paired host lab.

API=$P-api DB=$P-db WEB=$P-web
F=$WORK/files
FP=$F/policies
SJ=$F/scuro.json
mkdir -p "$FP" "$WORK/bad" "$WORK/keep" || exit 1

api_net() { printf '{"listen": [{"port": 8080, "from": ["%s"]}], "routes": [{"to": "%s", "port": 5432}%s], "remote": [{"peer": "lab", "vm": "gpu", "port": 9000}]}' "$WEB" "$DB" "${1:-}"; }
db_net() { printf '{"listen": [{"port": 5432, "from": ["%s"%s]}]}' "$API" "${1:-}"; }
web_net() { printf '{"routes": [{"to": "%s", "port": 8080}%s]%s}' "$API" "${1:-}" "${2:-}"; }

t_write() {
  mkpol "$FP/$API.json" "$API" "$(api_net)" &&
    mkpol "$FP/$DB.json" "$DB" "$(db_net)" &&
    mkpol "$FP/$WEB.json" "$WEB" "$(web_net)" &&
    for f in "$FP"/*.json; do scuro policy check "$f" || return 1; done
}
t_init_dry() { (cd "$F" && scuro project init -dry-run) && no_file "$SJ"; }
t_init() {
  (cd "$F" && scuro project init) &&
    jtest "$SJ" "len(d['members']) == 3 and all(m['file'].startswith('policies/') for m in d['members'])" &&
    jtest "$SJ" "sorted((r['from'], r['to']) for r in d['routes']) == sorted([('$API', '$DB'), ('$WEB', '$API'), ('$API', 'gpu.lab')])"
}
t_check_pass() { status 0 scuro project check "$F"; }
t_check_json() {
  json "$WORK/check.json" scuro project check -json "$F" &&
    jtest "$WORK/check.json" "d['project']['status'] == 'Pass' and all(c['result'] == 'Pass' for c in d['project']['checks'])"
}
t_no_replace() {
  cp "$SJ" "$WORK/keep/scuro.json" &&
    (cd "$F" && status 1 scuro project init) &&
    same_file "$WORK/keep/scuro.json" "$SJ"
}

# web now also calls db, and db lets it: a route the project does not list.
t_new_route_fails() {
  mkpol "$FP/$WEB.json" "$WEB" "$(web_net ", {\"to\": \"$DB\", \"port\": 5432}")" &&
    mkpol "$FP/$DB.json" "$DB" "$(db_net ", \"$WEB\"")" &&
    says "does not list" status 1 scuro project check "$F"
}
t_accept_dry() {
  cp "$SJ" "$WORK/keep/scuro.json" &&
    says "Found 1 change" scuro project accept -dry-run "$F" &&
    same_file "$WORK/keep/scuro.json" "$SJ"
}
t_accept() {
  scuro project accept "$F" &&
    jtest "$SJ" "len(d['routes']) == 4" &&
    status 0 scuro project check "$F"
}
t_accept_again() { says "Nothing was changed" scuro project accept "$F"; }

# web asks for db on 6379, which db does not allow: never listed.
t_blocked() {
  mkpol "$FP/$WEB.json" "$WEB" "$(web_net ", {\"to\": \"$DB\", \"port\": 5432}, {\"to\": \"$DB\", \"port\": 6379}")" &&
    says "does not work" status 1 scuro project check "$F" &&
    says "Nothing was changed" scuro project accept "$F" &&
    jtest "$SJ" "not any(r['port'] == 6379 for r in d['routes'])"
}
t_blocked_undo() {
  mkpol "$FP/$WEB.json" "$WEB" "$(web_net ", {\"to\": \"$DB\", \"port\": 5432}")" &&
    status 0 scuro project check "$F"
}

# A second route to the paired host fails until it is accepted.
t_remote() {
  mkpol "$FP/$WEB.json" "$WEB" "$(web_net ", {\"to\": \"$DB\", \"port\": 5432}" ', "remote": [{"peer": "lab", "vm": "gpu", "port": 9000}]')" &&
    status 1 scuro project check "$F" &&
    scuro project accept "$F" &&
    jtest "$SJ" "len(d['routes']) == 5" &&
    status 0 scuro project check "$F"
}

# A missing policy alone is Incomplete (2), and accept refuses. With a
# failure as well, the result is Fail (1).
t_missing() {
  mv "$FP/$DB.json" "$WORK/keep/" &&
    says "missing" status 2 scuro project check "$F" &&
    says "cannot be read" status 1 scuro project accept "$F"
}
t_fail_outranks() {
  cp "$FP/$API.json" "$WORK/keep/api.json" &&
    mkpol "$FP/$API.json" "$API" "$(api_net ", {\"to\": \"$WEB\", \"port\": 8081}")" &&
    status 1 scuro project check "$F"
}
t_restore() {
  mv "$WORK/keep/$DB.json" "$FP/" &&
    cp "$WORK/keep/api.json" "$FP/$API.json" &&
    status 0 scuro project check "$F"
}

# Connect and disconnect change both policy files and the project.
t_connect_files() {
  checked scuro project connect "$F" "$DB" "$WEB" 7000 &&
    jtest "$FP/$DB.json" "{'to': '$WEB', 'port': 7000} in d['network']['routes']" &&
    jtest "$FP/$WEB.json" "any(l['port'] == 7000 and l['from'] == ['$DB'] for l in d['network']['listen'])"
}
t_disconnect_files() {
  scuro project disconnect "$F" "$DB" "$WEB" 7000 &&
    jtest "$FP/$WEB.json" "'listen' not in d['network']" &&
    jtest "$SJ" "not any(r['port'] == 7000 for r in d['routes'])" &&
    status 0 scuro project check "$F"
}
t_invalid() {
  printf '{"version": 1, "members": [], "surprise": true}\n' >"$WORK/bad/scuro.json" &&
    status 2 scuro project check "$WORK/bad"
}

step "A directory of policy files (prefix $P)"
run_check "Write three test policies" t_write || { echo "Cannot continue without the policies. Log: $LOG"; exit 1; }
run_check "Preview a project with project init -dry-run" t_init_dry
if run_check "List the routes with project init" t_init; then
  run_check "Check passes" t_check_pass
  run_check "Check result as JSON" t_check_json
  run_check "Refuse to replace an existing project" t_no_replace
  run_check "Fail a new route that the project does not list" t_new_route_fails
  run_check "Show the change with accept -dry-run and change nothing" t_accept_dry
  run_check "List the route with accept, then pass" t_accept
  run_check "Report nothing to accept" t_accept_again
  run_check "Fail a one-sided route and never list it" t_blocked
  run_check "Pass again without the one-sided route" t_blocked_undo
  run_check "Fail a new paired-host route until it is accepted" t_remote
  run_check "Report a missing policy as Incomplete, and refuse accept" t_missing
  run_check "Report Fail when a route also fails" t_fail_outranks
  run_check "Pass with the files restored" t_restore
  if run_check "Connect two members: both files change" t_connect_files; then
    run_check "Disconnect them again" t_disconnect_files
  fi
  run_check "Refuse a project file with an unknown field" t_invalid
else
  skip "the checks that need the project"
fi

# --- part two: a project of VMs, in the order a user works ------------------
#
# Create the project, create its VMs in it, connect them. The VMs are saved
# and never started.

VP=$P-vms
VJ=$PROJECTS_DIR/$VP/scuro.json

made() { MADE_VMS="$MADE_VMS $1"; }
unmade() {
  new=""
  for n in $MADE_VMS; do [ "$n" = "$1" ] || new="$new $n"; done
  MADE_VMS=$new
}
from_args() { [ "$IMAGE" = debian ] || printf '%s\n' -from "$IMAGE"; }
members() {
  json "$WORK/members.json" scuro project show -json "$VP" &&
    jtest "$WORK/members.json" "$1"
}

t_image() {
  json "$WORK/images.json" scuro image ls -json &&
    jtest "$WORK/images.json" "any(i.get('name') == '$IMAGE' for i in d.get('images') or [])"
}
t_project_create() {
  scuro project create "$VP" || return 1
  MADE_PROJECTS="$MADE_PROJECTS $VP"
  jtest "$VJ" "d['members'] == [] and d['routes'] == []" &&
    says "no members" status 2 scuro project check "$VP"
}
t_create_in() {
  for vm in "$API" "$DB" "$WEB"; do
    # shellcheck disable=SC2046
    says "Added $vm to $VP" scuro create -project "$VP" -image "$IMAGE" -hostname "$vm" $(from_args) "$vm" || return 1
    made "$vm"
  done
  members "sorted(m['name'] for m in d['project']['members']) == sorted(['$API', '$DB', '$WEB']) and all(m['kind'] == 'vm' for m in d['project']['members'])"
}
t_connect() {
  checked scuro project connect "$VP" "$WEB" "$API" 8080 &&
    checked scuro project connect "$VP" "$API" "$DB" 5432 &&
    jtest "$VJ" "sorted((r['from'], r['to'], r['port']) for r in d['routes']) == sorted([('$WEB', '$API', 8080), ('$API', '$DB', 5432)])" &&
    status 0 scuro project check "$VP"
}
t_saved_policy() {
  scuro policy save "$DB" "$WORK/db-saved.json" &&
    jtest "$WORK/db-saved.json" "any(l['port'] == 5432 and l['from'] == ['$API'] for l in d['network']['listen'])"
}
t_readd() {
  cp "$VJ" "$WORK/keep/vms.json" &&
    says "already in" status 1 scuro project add "$VP" "$DB" &&
    same_file "$WORK/keep/vms.json" "$VJ"
}
# A change made outside the project is checked at once, then accepted.
t_outside_change() {
  python3 - "$WORK/db-saved.json" <<'PY' &&
import json, sys
with open(sys.argv[1]) as f:
    p = json.load(f)
p["network"]["host_exec"] = True
with open(sys.argv[1], "w") as f:
    json.dump(p, f, indent=2)
PY
    says "The check of project $VP fails" scuro policy apply -y "$DB" "$WORK/db-saved.json" &&
    status 1 scuro project check "$VP" &&
    scuro project accept "$VP" &&
    jtest "$VJ" "d['host_exec'] == ['$DB']" &&
    status 0 scuro project check "$VP"
}
t_disconnect() {
  scuro project disconnect "$VP" "$WEB" "$API" 8080 &&
    jtest "$VJ" "len(d['routes']) == 1" &&
    status 0 scuro project check "$VP"
}
t_remove() {
  checked scuro project remove "$VP" "$WEB" &&
    members "sorted(m['name'] for m in d['project']['members']) == sorted(['$API', '$DB'])"
}
t_add_back() { says "Added $WEB to $VP" scuro project add "$VP" "$WEB"; }
# A clone of api is not allowed into db: its route is one-sided until it is
# connected.
t_clone() {
  says "does not work" scuro clone -project "$VP" -hostname "$API-2" "$API" "$API-2" || return 1
  made "$API-2"
  members "any(m['name'] == '$API-2' for m in d['project']['members'])" &&
    status 1 scuro project check "$VP" &&
    scuro project connect "$VP" "$API-2" "$DB" 5432 &&
    status 0 scuro project check "$VP"
}
# A label change leaves the hostname, the project file and its check alone.
t_label_vm() {
  cp "$VJ" "$WORK/keep/label.json" &&
    says "Changed the label of $API-2" scuro rename "$API-2" "Copy of $API" &&
    same_file "$WORK/keep/label.json" "$VJ" &&
    json "$WORK/label-info.json" scuro info -json "Copy of $API" &&
    jtest "$WORK/label-info.json" "d['name'] == '$API-2' and d['info']['label'] == 'Copy of $API'" &&
    members "any(m['name'] == '$API-2' for m in d['project']['members'])" &&
    status 0 scuro project check "$VP"
}
t_rm_vm() {
  says "Removed it from the project $VP" scuro rm -y "$API-2" || return 1
  unmade "$API-2"
  members "not any(m['name'] == '$API-2' for m in d['project']['members'])"
}
t_project_rename() {
  scuro project rename "$VP" "$VP-moved" || return 1
  MADE_PROJECTS="$MADE_PROJECTS $VP-moved"
  json "$WORK/ls.json" scuro project ls -json &&
    jtest "$WORK/ls.json" "any(p['name'] == '$VP-moved' and p['status'] == 'Pass' for p in d['projects'])" &&
    status 2 scuro project check "$VP"
}

step "A project of VMs (image $IMAGE)"
if [ "$DO_VMS" -eq 0 ]; then
  skip "saved VMs (-no-vms)"
elif ! run_check "Find the image $IMAGE" t_image; then
  skip "saved VMs (no image $IMAGE; choose one with -image)"
elif ! run_check "Create an empty project" t_project_create; then
  skip "the project checks of the VMs"
elif ! run_check "Create three VMs in the project" t_create_in; then
  skip "the project checks of the VMs"
else
  if run_check "Connect them: both policies change and the check passes" t_connect; then
    run_check "Find the listen rule in the saved policy" t_saved_policy
    run_check "Refuse to add a member again" t_readd
    if run_check "Check a policy change made outside the project, then accept it" t_outside_change; then
      run_check "Disconnect two members" t_disconnect
    fi
  fi
  if run_check "Remove a member, keeping its VM" t_remove; then
    run_check "Add it back" t_add_back
  fi
  if run_check "Clone a member into the project and connect it" t_clone; then
    run_check "Change a member VM's label: the project stays the same" t_label_vm
    run_check "Remove a member VM: the project follows" t_rm_vm
  fi
  run_check "Rename the project" t_project_rename
fi

step "Cleanup"
if cleanup; then
  ok "Removed the test VMs and projects"
else
  bad "Removed the test VMs and projects"
  FAILED="$FAILED
      - Cleanup"
fi

step "Result"
printf '   %d passed, %d failed, %d skipped\n' "$N_OK" "$N_BAD" "$N_SKIP"
printf '   Log: %s\n' "$LOG"
if [ -n "$FAILED" ]; then
  printf '   Failed:%s\n' "$FAILED"
  exit 1
fi
exit 0
