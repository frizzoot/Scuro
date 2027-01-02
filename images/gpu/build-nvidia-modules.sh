#!/bin/sh
# Build NVIDIA's open GPU kernel modules for the Scuro guest kernel.
#
#   images/gpu/build-nvidia-modules.sh KERNEL_SRC VERSION [KERNEL_OUT] [SOURCE_COMMIT]
#
# KERNEL_OUT is the output directory of a kernel built with O= (scuro kernel
# build gpu keeps both; scuro gpu setup runs this with them).
# When the guest kernel enforces module signatures (images/kernel/gpu.config), the
# modules are signed with that kernel build's own key.
#
# Uses the source Ubuntu ships in /usr/src/nvidia-VER when it is installed
# (nvidia-kernel-source-NNN-open), otherwise NVIDIA's tagged release from
# github.com/NVIDIA/open-gpu-kernel-modules. The version must match the
# user-space packages that go into the image exactly.
# Output: BUILD/nvidia/VER/KERNEL_SHA/{nvidia.ko,nvidia-uvm.ko,kernel.json},
# where BUILD is build/ in a checkout and ~/.cache/scuro otherwise. No sudo needed.
set -eu
. "$(dirname "$0")/../../packaging/ui.sh"

USAGE="usage: build-nvidia-modules.sh KERNEL_SRC VERSION [KERNEL_OUT] [SOURCE_COMMIT]"
KSRC=${1:?$USAGE}
VER=${2:?$USAGE}
case "$VER" in *[!0-9.]*|"") cli_error "The driver version $VER is not valid"; exit 1;; esac
KSRC=$(cd "$KSRC" && pwd)
KOUT=$(cd "${3:-$KSRC}" && pwd)
REF="refs/tags/$VER"
if [ -n "${4:-}" ]; then
  case "$4" in *[!0-9a-f]*) cli_error "The source commit $4 is not valid"; exit 1 ;; esac
  [ "${#4}" = 40 ] || { cli_error "The source commit $4 is not valid"; exit 1; }
  REF=$4
fi

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
KERNEL_SHA=$(sha256sum "$KOUT/arch/x86/boot/bzImage" | cut -d' ' -f1)
CERT_SHA=$(sha256sum "$KOUT/certs/signing_key.x509" | cut -d' ' -f1)
BASE="$(build_dir "$ROOT")/nvidia/$VER"
OUT="$BASE/$KERNEL_SHA"
if [ -f "$OUT/kernel.json" ] && [ -f "$OUT/nvidia.ko" ] && [ -f "$OUT/nvidia-uvm.ko" ]; then
  cli_ok "Reused the NVIDIA $VER modules for this kernel"
  cli_rows Directory "$OUT"
  exit 0
fi
[ ! -e "$OUT" ] || { cli_error "Cannot build the modules. An unfinished build is in $OUT"; cli_hint "Examine this directory, then move it or delete it"; exit 1; }
mkdir -p "$BASE"
STAGE=$(mktemp -d "$BASE/.build-$KERNEL_SHA.XXXXXXXX")
WORK="$STAGE/src"
# Failures retain this uniquely owned build, with its log. No older module
# generation is removed.
LOG="$STAGE/build.log"

if [ ! -f "$KOUT/Module.symvers" ]; then
  cli_error "Cannot build the modules. $KOUT has no Module.symvers"
  cli_hint "Build the whole kernel first: scuro kernel build gpu"
  exit 1
fi
if [ "$KOUT" = "$KSRC" ]; then
  KREL=$(make -s -C "$KSRC" kernelrelease)
else
  KREL=$(make -s -C "$KSRC" O="$KOUT" kernelrelease)
fi
HASH=""
if grep -q '^CONFIG_MODULE_SIG=y' "$KOUT/.config"; then
  HASH=$(sed -n 's/^CONFIG_MODULE_SIG_HASH="\(.*\)"/\1/p' "$KOUT/.config")
  [ -f "$KOUT/certs/signing_key.pem" ] && [ -x "$KOUT/scripts/sign-file" ] ||
    { cli_error "Cannot sign the modules. $KOUT has no signing key or sign-file"; exit 1; }
  [ -n "$HASH" ] || { cli_error "Cannot read the module signing hash"; exit 1; }
fi

mkdir -p "$WORK"
if [ -f "/usr/src/nvidia-$VER/Kbuild" ]; then
  SOURCE="/usr/src/nvidia-$VER"
  cp -a "/usr/src/nvidia-$VER/." "$WORK/"
  MKDIR="$WORK"
else
  SOURCE="NVIDIA open-gpu-kernel-modules ${REF#refs/tags/}"
  cli_progress "Downloading NVIDIA's module source $VER"
  case "$REF" in refs/tags/*) cli_warn "The source of NVIDIA $VER is not pinned to a commit. It is used as GitHub sends it" ;; esac
  TGZ="$STAGE/open-gpu-kernel-modules-$VER.tar.gz"
  curl -fsSL -o "$TGZ" "https://github.com/NVIDIA/open-gpu-kernel-modules/archive/$REF.tar.gz"
  tar -C "$WORK" --strip-components=1 -xzf "$TGZ"
  # The top-level make builds NVIDIA's OS-independent core (src/nvidia) first;
  # kernel-open alone has no nv-kernel.o to link.
  MKDIR="$WORK"
fi

cli_progress "Building the NVIDIA $VER modules for Linux $KREL. Log: $LOG"
# Only these two go in the driver volume. The source also has modules for
# monitors and network cards; the empty name leaves out the core that only
# those need.
mods="nvidia nvidia-uvm"
make -C "$MKDIR" -j"$(nproc)" SYSSRC="$KSRC" SYSOUT="$KOUT" \
  NV_KERNEL_MODULES="$mods" nv_modeset_kernel_o_binary= modules >"$LOG" 2>&1 || {
  cli_error "Cannot build the NVIDIA $VER modules. Log: $LOG"
  grep -iE "error|\*\*\*|undefined" "$LOG" | head -15 | sed 's/^/    /' >&2
  exit 1
}

for m in $mods; do
  ko=$(find "$WORK" -name "$m.ko" | head -1)
  [ -n "$ko" ] || { cli_error "The build made no $m.ko. Log: $LOG"; exit 1; }
  install -m 0644 "$ko" "$STAGE/$m.ko"
  strip --strip-debug "$STAGE/$m.ko" # before signing: stripping would break the signature
  if [ -n "$HASH" ]; then
    "$KOUT/scripts/sign-file" "$HASH" "$KOUT/certs/signing_key.pem" "$KOUT/certs/signing_key.x509" "$STAGE/$m.ko"
    modinfo -F signer "$STAGE/$m.ko" | grep -q . || { cli_error "Cannot sign $m.ko"; exit 1; }
  fi
  vm=$(modinfo -F vermagic "$STAGE/$m.ko")
  case "$vm" in
    "$KREL "*) ;;
    *) cli_error "$m.ko is for '$vm', not for the guest kernel $KREL"; exit 1;;
  esac
done
rm -rf "$WORK"
NVIDIA_SHA=$(sha256sum "$STAGE/nvidia.ko" | cut -d' ' -f1)
UVM_SHA=$(sha256sum "$STAGE/nvidia-uvm.ko" | cut -d' ' -f1)
printf '{"kernel_sha256":"%s","certificate_sha256":"%s","nvidia":"%s","nvidia_sha256":"%s","nvidia_uvm_sha256":"%s"}\n' \
  "$KERNEL_SHA" "$CERT_SHA" "$VER" "$NVIDIA_SHA" "$UVM_SHA" > "$STAGE/kernel.json"
chmod 0755 "$STAGE"
mv -T "$STAGE" "$OUT"
cli_ok "Built the NVIDIA $VER modules"
cli_rows Kernel "$KREL" Source "$SOURCE" Directory "$OUT"
