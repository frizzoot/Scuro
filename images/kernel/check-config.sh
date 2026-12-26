#!/bin/sh
# Usage: check-config.sh KERNEL_SRC_DIR cpu|gpu|gpu-amd OUTDIR [x86|arm64]
#        check-config.sh --fragment LINUX_MAJOR cpu|gpu|gpu-amd [x86|arm64]   (print the options asked for)
#        check-config.sh --protections CONFIG cpu|gpu|gpu-amd [x86|arm64]     (check only the protections of a .config)
# Builds allnoconfig + the fragments common, x86 or arm64, linux-7 (for Linux 7)
# and cpu or gpu. Fails if any requested option is missing or has a different
# value in the final .config (Kconfig drops options with unmet dependencies
# without a warning). Needs flex, bison, gcc, make. The architecture is that of
# this computer unless you name it. For another one, set CROSS_COMPILE.
#
# allnoconfig turns off every option that nobody asks for. The protections
# against processor flaws must not be lost that way, so each one that Linux turns
# on by default is asked for, also those of a newer Linux. That search is only a
# help. The list below decides: a kernel without one of these is not built.
set -eu
# As Linux 6.18 names them. If a newer Linux has no option with one of these
# names, find out what replaced it before you change the list.
protections_x86='CPU_MITIGATIONS MITIGATION_PAGE_TABLE_ISOLATION MITIGATION_RETPOLINE
  MITIGATION_RETHUNK MITIGATION_UNRET_ENTRY MITIGATION_CALL_DEPTH_TRACKING
  MITIGATION_IBPB_ENTRY MITIGATION_IBRS_ENTRY MITIGATION_SRSO MITIGATION_SLS
  MITIGATION_GDS MITIGATION_RFDS MITIGATION_SPECTRE_BHI MITIGATION_MDS MITIGATION_TAA
  MITIGATION_MMIO_STALE_DATA MITIGATION_L1TF MITIGATION_RETBLEED MITIGATION_SPECTRE_V1
  MITIGATION_SPECTRE_V2 MITIGATION_SRBDS MITIGATION_SSB MITIGATION_ITS MITIGATION_TSA'
protections_arm64='CPU_MITIGATIONS UNMAP_KERNEL_AT_EL0 MITIGATE_SPECTRE_BRANCH_HISTORY
  ARM64_ERRATUM_3194386 SHADOW_CALL_STACK ARM64_PAN ARM64_SW_TTBR0_PAN ARM64_EPAN
  ARM64_E0PD ARM64_PTR_AUTH_KERNEL ARM64_BTI ARM64_GCS'
if [ "$#" -lt 3 ] || [ "$#" -gt 4 ]; then
  echo "Usage: sh check-config.sh KERNEL_SRC_DIR cpu|gpu|gpu-amd OUTDIR [x86|arm64]" >&2
  echo "       sh check-config.sh --fragment LINUX_MAJOR cpu|gpu|gpu-amd [x86|arm64]" >&2
  echo "       sh check-config.sh --protections CONFIG cpu|gpu|gpu-amd [x86|arm64]" >&2
  exit 2
fi
src=$1; kind=$2; out=$3; arch=${4:-$(uname -m)}; major=
case "$src" in
  --fragment) major=$2; kind=$3 ;;
  --protections) config=$2; kind=$3 ;;
esac
case "$arch" in x86_64) arch=x86 ;; aarch64) arch=arm64 ;; esac
case "$arch-$kind" in
  x86-cpu|x86-gpu|x86-gpu-amd|arm64-cpu) ;;
  arm64-gpu|arm64-gpu-amd) echo "Scuro has no GPU kernel for ARM. Use cpu." >&2; exit 2 ;;
  x86-*|arm64-*) echo "Use cpu, gpu, or gpu-amd for the kernel configuration." >&2; exit 2 ;;
  *) echo "Scuro has no kernel configuration for $arch." >&2; exit 2 ;;
esac
if [ "$arch" = x86 ]; then protections=$protections_x86; else protections=$protections_arm64; fi
check_protections() { # CONFIG
  lost=0
  for name in $protections; do
    grep -qx "CONFIG_$name=y" "$1" && continue
    echo "UNSAFE  CONFIG_$name is off or does not exist, and every Scuro kernel must have it"
    lost=1
  done
  return "$lost"
}
if [ "$src" = --protections ]; then
  [ -r "$config" ] || { echo "Cannot read $config" >&2; exit 1; }
  check_protections "$config"; exit
fi
here=$(cd "$(dirname "$0")" && pwd)
[ -n "$major" ] || major=$(sed -n 's/^VERSION = //p' "$src/Makefile")
case "$major" in ''|*[!0-9]*) echo "Cannot read the kernel version in $src/Makefile" >&2; exit 1 ;; esac
set -- "$here/common.config" "$here/$arch.config"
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
# A line of a fragment comes later, so it wins over these.
awk '/^[[:space:]]*(menu)?config /{ name = $2 }
  name ~ /^MITIGATION_|ERRATUM|^SOCIONEXT_SYNQUACER_PREITS$/ && /^[[:space:]]*default y/ {
    print "CONFIG_" name "=y"; name = "" }' "$src/arch/$arch/Kconfig" > "$out/mitigations.config"
cat "$out/mitigations.config" "$out/fragment.config" > "$out/all.config"
make -C "$src" ARCH="$arch" O="$(cd "$out" && pwd)" KCONFIG_ALLCONFIG="$(cd "$out" && pwd)/all.config" allnoconfig >/dev/null
# second pass resolves dependencies of options set in the first
make -C "$src" ARCH="$arch" O="$(cd "$out" && pwd)" KCONFIG_ALLCONFIG="$(cd "$out" && pwd)/all.config" allnoconfig >/dev/null
bad=0
check_protections "$out/.config" || bad=1
# One that is not in the list. The compiler can be too old for it, or it has no use
# here. The build goes on without it.
while IFS= read -r line; do
  grep -qx "$line" "$out/.config" || echo "NOTE    $line stays off with this compiler and these options"
done < "$out/mitigations.config"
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
if [ "$bad" -ne 0 ]; then echo "FAIL: $arch $kind"; exit 1; fi
echo "OK: $arch $kind config matches its fragments"
