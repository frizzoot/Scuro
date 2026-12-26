#!/bin/sh
# Let your user run `scuro gpu take` and `give` without a password, or stop.
#
#   sh packaging/gpu-passwordless.sh on      # for you, or for SCURO_GPU_USERS="a b"
#   sh packaging/gpu-passwordless.sh off
#
# Without this, those commands still work, and ask for your password. With it,
# anything running as these users can stop the desktop and take the GPU. It allows
# nothing else: only starting or stopping scuro-gpu@CARD.service and stopping its safety timer.
set -eu
. "$(dirname "$0")/ui.sh"

RULE=/etc/polkit-1/rules.d/50-scuro-gpu.rules
case "${1:-}" in
  off)
    sudo rm -f "$RULE"
    ok "Removed; scuro gpu take and give will ask for a password"
    ;;
  on)
    USERS=${SCURO_GPU_USERS:-$(id -un)}
    LIST=""
    for u in $USERS; do
      id "$u" >/dev/null 2>&1 || { err "No such user: $u"; exit 1; }
      case "$u" in *[!a-z0-9_-]*) err "Bad user name: $u"; exit 1 ;; esac
      LIST="$LIST\"$u\", "
    done
    TMP=$(mktemp)
    trap 'rm -f "$TMP"' EXIT
    sed "s/SCURO_GPU_USERS/$LIST/" "$(dirname "$0")/polkit/50-scuro-gpu.rules" > "$TMP"
    sudo install -o root -g root -m 0644 "$TMP" "$RULE"
    ok "Installed $RULE for: $USERS"
    ;;
  *) sed -n '3,4p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
esac
