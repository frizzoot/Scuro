#!/bin/sh
# Deterministic provenance for Go's ELF build-ID note. No time or host paths.
# Usage: build-stamp.sh [AGENT_SHA256]
#   AGENT_SHA256  hash of the guest agent built without this stamp
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd -P)
AGENT=${1:-unknown}
case "$AGENT" in
    unknown) ;;
    *[!a-f0-9]*) echo 'The agent hash must be hexadecimal' >&2; exit 1 ;;
esac
RELEASE=$(cat "$ROOT/VERSION")
case "$RELEASE" in ''|*[!a-zA-Z0-9.+-]*) echo 'Invalid VERSION' >&2; exit 1 ;; esac
if [ "${#RELEASE}" -gt 64 ] || ! printf '%s\n' "$RELEASE" | LC_ALL=C grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?(\+[A-Za-z0-9.-]+)?$'; then
    echo 'VERSION must be a v-prefixed semantic version' >&2
    exit 1
fi
REVISION=unknown
SOURCE_STATE=unknown
if [ "$(git -C "$ROOT" rev-parse --show-toplevel 2>/dev/null || true)" = "$ROOT" ]; then
    REVISION=$(git -C "$ROOT" rev-parse --verify HEAD)
    case "$REVISION" in ''|*[!a-f0-9]*) exit 1 ;; esac
    STATUS=$(git -C "$ROOT" status --porcelain --untracked-files=normal)
    if [ -z "$STATUS" ]; then SOURCE_STATE=clean; else SOURCE_STATE=modified; fi
fi
printf 'scuro.v1:%s:%s:%s:%s\n' "$RELEASE" "$REVISION" "$SOURCE_STATE" "$AGENT"
