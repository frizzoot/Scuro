# shellcheck shell=sh disable=SC2034 # the scripts that source this file read its variables
# Terminal output for Scuro's shell scripts (the installer, the uninstaller and
# the image and GPU build tools), and the build directory of the tools. Each
# script writes its messages with their capitals; nothing here changes them.

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != dumb ]; then
  C_OK=$(printf '\033[32m'); C_WARN=$(printf '\033[33m'); C_BAD=$(printf '\033[31m')
  C_HEAD=$(printf '\033[1m'); C_DIM=$(printf '\033[2m'); C_OFF=$(printf '\033[0m')
else
  C_OK=; C_WARN=; C_BAD=; C_HEAD=; C_DIM=; C_OFF=
fi
case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in
  *UTF-8*|*utf8*|*UTF8*|*utf-8*) T_OK='✓'; T_WARN='!'; T_BAD='✗'; T_INFO='·' ;;
  *) T_OK='ok'; T_WARN='!!'; T_BAD='XX'; T_INFO='--' ;;
esac

# Counters the installer and uninstaller report at the end. TOTAL_STEPS, when
# a script sets it, numbers the steps as [n/TOTAL].
N_OK=0; N_WARN=0; N_BAD=0; STEP=0
WARNINGS=""
STAGE=""
: "${TOTAL_STEPS:=0}"

ok()   { N_OK=$((N_OK + 1)); printf '   %s%s%s %s\n' "$C_OK" "$T_OK" "$C_OFF" "$*"; }
warn() {
  N_WARN=$((N_WARN + 1))
  printf '   %s%s %s%s\n' "$C_WARN" "$T_WARN" "$*" "$C_OFF"
  WARNINGS="$WARNINGS
   - $*"
}
bad()  { N_BAD=$((N_BAD + 1)); printf '   %s%s %s%s\n' "$C_BAD" "$T_BAD" "$*" "$C_OFF"; }
err()  { printf '   %s%s %s%s\n' "$C_BAD" "$T_BAD" "$*" "$C_OFF" >&2; }
info() { printf '   %s%s %s%s\n' "$C_DIM" "$T_INFO" "$*" "$C_OFF"; }
step() {
  STAGE=$*
  STEP=$((STEP + 1))
  if [ "$TOTAL_STEPS" -gt 0 ]; then
    printf '\n%s[%d/%d] %s%s\n' "$C_HEAD" "$STEP" "$TOTAL_STEPS" "$*" "$C_OFF"
  else
    printf '\n%s%s%s\n' "$C_HEAD" "$*" "$C_OFF"
  fi
}

# The form of scuro's own lines (internal/cli/ui.go, docs/cli.md "Output
# standard"), for the build scripts that scuro commands run: the kernel,
# module and volume builds. A progress line is dim and not indented. A result
# starts with "OK:", and its facts follow as aligned rows. Errors and warnings
# go to stderr, and a hint follows an error.
cli_progress() { printf '%s%s%s\n' "$C_DIM" "$*" "$C_OFF"; }
cli_ok()       { printf '%sOK:%s %s\n' "$C_HEAD$C_OK" "$C_OFF" "$*"; }
cli_warn()     { printf '%sWarning:%s %s\n' "$C_WARN" "$C_OFF" "$*" >&2; }
cli_error()    { printf '%sError:%s %s\n' "$C_BAD" "$C_OFF" "$*" >&2; }
cli_hint()     { printf '    %sHint:%s %s\n' "$C_DIM" "$C_OFF" "$*" >&2; }
# cli_rows LABEL VALUE [LABEL VALUE]...: the facts under a result.
cli_rows() {
  _w=0; _i=0
  for _a do
    _i=$((_i + 1))
    if [ $((_i % 2)) -eq 1 ] && [ "${#_a}" -gt "$_w" ]; then _w=${#_a}; fi
  done
  while [ "$#" -ge 2 ]; do
    _pad=$(printf "%-${_w}s" "$1")
    printf '    %s%s%s  %s\n' "$C_DIM" "$_pad" "$C_OFF" "$2"
    shift 2
  done
}
# cli_size BYTES: a size as the output standard writes it, MiB below 1 GiB.
cli_size() {
  awk -v b="$1" 'BEGIN { if (b < 1073741824) printf "%d MiB\n", (b + 1048575) / 1048576; else printf "%.1f GiB\n", b / 1073741824 }'
}

# build_dir ROOT: where a tool writes what it builds. A checkout uses its own
# build/ directory; the root-owned copies in /usr/libexec/scuro or
# /usr/local/libexec/scuro use the user's cache. SCURO_BUILD_DIR overrides both.
build_dir() {
  if [ -n "${SCURO_BUILD_DIR:-}" ]; then printf '%s\n' "$SCURO_BUILD_DIR"
  elif [ -f "$1/go.mod" ]; then printf '%s\n' "$1/build"
  else printf '%s\n' "${XDG_CACHE_HOME:-$HOME/.cache}/scuro"
  fi
}
