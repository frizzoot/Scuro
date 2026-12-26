#!/bin/sh
# Usage: check-config.sh KERNEL_SRC_DIR cpu|gpu|gpu-amd OUTDIR
#        check-config.sh --fragment LINUX_MAJOR cpu|gpu|gpu-amd   (print the options asked for)
# Builds allnoconfig + common + (cpu|gpu) fragments, with linux-7.config between
# them for Linux 7. Fails if any requested option is missing or has a different
# value in the final .config (Kconfig drops options with unmet dependencies
# without a warning). Needs flex, bison, gcc, make.
set -eu
if [ "$#" -ne 3 ]; then
  echo "Usage: sh check-config.sh KERNEL_SRC_DIR cpu|gpu|gpu-amd OUTDIR" >&2
  echo "       sh check-config.sh --fragment LINUX_MAJOR cpu|gpu|gpu-amd" >&2
  exit 2
fi
src=$1; kind=$2; out=$3; major=
if [ "$src" = --fragment ]; then major=$2; kind=$3; fi
case "$kind" in
  cpu|gpu|gpu-amd) ;;
  *) echo "Use cpu, gpu, or gpu-amd for the kernel configuration." >&2; exit 2 ;;
esac
here=$(cd "$(dirname "$0")" && pwd)
[ -n "$major" ] || major=$(sed -n 's/^VERSION = //p' "$src/Makefile")
case "$major" in ''|*[!0-9]*) echo "Cannot read the kernel version in $src/Makefile" >&2; exit 1 ;; esac
set -- "$here/common.config"
[ "$major" -lt 7 ] || set -- "$@" "$here/linux-7.config"
set -- "$@" "$here/$kind.config"
for fragment in "$@"; do
  [ -r "$fragment" ] || { echo "Cannot read kernel configuration fragment $fragment" >&2; exit 1; }
done
# A later fragment overrides an earlier one: keep only the last line per option.
fragment() {
  cat "$@" | sed 's/[[:space:]]*#.*$//' | grep -v '^[[:space:]]*$' |
    awk -F= '{ v[$1]=$0; if (!($1 in o)) { o[$1]=++n; k[n]=$1 } } END { for (i=1;i<=n;i++) print v[k[i]] }'
}
if [ "$src" = --fragment ]; then fragment "$@"; exit; fi
mkdir -p "$out"
fragment "$@" > "$out/fragment.config"
# Every option this kernel version has, read once: the source has over a
# thousand Kconfig files.
grep -rhE --include="Kconfig*" "^[[:space:]]*(menu)?config [A-Za-z0-9_]+[[:space:]]*$" "$src" |
  awk '{ print "CONFIG_" $2 }' > "$out/options"
make -C "$src" O="$(cd "$out" && pwd)" KCONFIG_ALLCONFIG="$(cd "$out" && pwd)/fragment.config" allnoconfig >/dev/null
# second pass resolves dependencies of options set in the first
make -C "$src" O="$(cd "$out" && pwd)" KCONFIG_ALLCONFIG="$(cd "$out" && pwd)/fragment.config" allnoconfig >/dev/null
bad=0
while IFS= read -r line; do
  case "$line" in CONFIG_*=*) ;; *) continue ;; esac
  name=${line%%=*}; want=${line#*=}
  if ! grep -qx "$name" "$out/options"; then
    echo "GONE    $name does not exist in this kernel version (ignored)"; continue
  fi
  want=${want%%[[:space:]]#*}; want=$(printf '%s' "$want" | sed 's/[[:space:]]*#.*//')
  if [ "$want" = n ]; then
    grep -q "^$name=" "$out/.config" && { echo "WRONG   $name wanted off, is on"; bad=1; }
    continue
  fi
  got=$(grep "^$name=" "$out/.config" | head -1 || true)
  [ "$got" = "$name=$want" ] || { echo "DROPPED $name=$want (got: ${got:-unset})"; bad=1; }
done < "$out/fragment.config"
if [ "$bad" -ne 0 ]; then echo "FAIL: $kind"; exit 1; fi
echo "OK: $kind config matches its fragments"
