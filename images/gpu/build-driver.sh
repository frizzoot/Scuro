#!/bin/sh
# Build a signed GPU driver volume: NVIDIA's kernel modules (built and signed
# for one GPU kernel by build-nvidia-modules.sh), the GSP firmware and NVIDIA's
# user space (libcuda, NVML, nvidia-smi) for one driver version, plus Scuro's
# VRAM wipe tool. A policy attaches it with "gpu": {"driver": NAME} and
# "boot": {"kernel": "gpu"}, so any image, the Debian machine included, gets
# the GPU without GPU software of its own.
#
#   images/gpu/build-driver.sh KERNEL VERSION [--no-install]
#   images/gpu/build-driver.sh ~/scuro-kernel/vmlinuz-gpu 595.112.07
#
# KERNEL is the GPU kernel the modules were built for; its modules must be in
# BUILD/nvidia/VERSION/KERNEL_SHA256/ (BUILD is build/ in a checkout and
# ~/.cache/scuro otherwise). scuro gpu setup runs this after the modules. NVIDIA's packages come from NVIDIA's
# Debian 13 archive: its signing key is checked against a fixed fingerprint,
# the index against the signed Release file and every package against the
# index. Prints the name of each volume. Needs curl, gpg, gpgv, dpkg-deb, cc, and
# what images/build-volume.sh needs.
set -eu
. "$(dirname "$0")/../../packaging/ui.sh"

USAGE="usage: build-driver.sh KERNEL VERSION [--no-install]"
KERNEL=${1:?$USAGE}
VER=${2:?$USAGE}
INSTALL=""
case "${3:-}" in "") ;; --no-install) INSTALL=--no-install ;; *) echo "$USAGE" >&2; exit 2 ;; esac
case "$VER" in *[!0-9.]*|"") cli_error "The driver version $VER is not valid"; exit 1 ;; esac
for t in curl gpg gpgv dpkg-deb cc sha256sum flock; do
  command -v "$t" >/dev/null 2>&1 || { cli_error "Cannot find the program $t"; exit 1; }
done

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BASE=https://developer.download.nvidia.com/compute/cuda/repos/debian13/x86_64
KEYFILE=8793F200.pub
FPR=02182E60104FCDC26EAE1B8597A5D4CB8793F200
# What the driver needs at run time; their NVIDIA dependencies at the same
# version come along.
SEEDS="libcuda1 libnvidia-ml1 nvidia-smi firmware-nvidia-gsp libnvidia-ptxjitcompiler1"
KSHA=$(sha256sum "$KERNEL" | cut -d' ' -f1)
KSHORT=$(printf '%.16s' "$KSHA")
# The revision counts what Scuro puts into a volume of one driver version: its
# wipe tool and the choice of files below. Raise it when they change, together
# with DriverRevision in internal/app/driver_volumes.go. An installed volume is
# never replaced, so without a new name a host would keep the old files.
REVISION=1
DRIVER=nvidia-$(echo "$VER" | tr . -)-$KSHORT
NAME=$DRIVER-r$REVISION
BUILD=$(build_dir "$ROOT")
MODS="$BUILD/nvidia/$VER/$KSHA"
[ -f "$MODS/kernel.json" ] && [ -f "$MODS/nvidia.ko" ] && [ -f "$MODS/nvidia-uvm.ko" ] || {
  cli_error "Cannot find the NVIDIA $VER modules for this kernel in $MODS"
  cli_hint "Build them with scuro gpu setup -keep-kernel"
  exit 1
}
grep -q "\"kernel_sha256\":\"$KSHA\"" "$MODS/kernel.json" || { cli_error "The modules in $MODS are for a different kernel"; exit 1; }

WORK="$BUILD/driver/$DRIVER"
mkdir -p "$BUILD/driver"
exec 9>"$WORK.lock"
flock -n 9 || { cli_error "Cannot build $NAME. Another build of it is running"; exit 1; }
rm -rf "$WORK"
# These files become a root-owned, read-only guest filesystem. The
# unprivileged workload must be able to traverse it and load its libraries.
umask 022
mkdir -p "$WORK/dl" "$WORK/x" "$WORK/tree"
DL="$WORK/dl"
fetch() { curl -fsSL --retry 3 -o "$2" "$1"; }

cli_progress "Verifying NVIDIA's archive key"
fetch "$BASE/$KEYFILE" "$DL/key.asc"
# gpgv trusts every key of its keyring, so the file must hold this one key, and
# the keyring is the export of that key alone, not the file that was sent.
got=$(gpg --batch --with-colons --show-keys "$DL/key.asc" 2>/dev/null |
  awk -F: '/^(pub|sec):/ {main = 1} /^fpr:/ && main {print $10; main = 0}' | tr '\n' ' ')
[ "$got" = "$FPR " ] || { cli_error "Cannot use NVIDIA's archive key. Its fingerprint is ${got:-unknown }and not only $FPR"; exit 1; }
mkdir -m 0700 "$DL/gnupg"
gpg --homedir "$DL/gnupg" --batch --quiet --import "$DL/key.asc" 2>/dev/null &&
  gpg --homedir "$DL/gnupg" --batch --export "$FPR" > "$DL/key.gpg" && [ -s "$DL/key.gpg" ] ||
  { cli_error "Cannot read NVIDIA's archive key"; exit 1; }

cli_progress "Verifying NVIDIA's signed package index"
if fetch "$BASE/InRelease" "$DL/InRelease" 2>/dev/null; then
  gpgv --keyring "$DL/key.gpg" --output "$DL/Release" "$DL/InRelease" 2>/dev/null ||
    { cli_error "Cannot verify InRelease with NVIDIA's archive key"; exit 1; }
else
  fetch "$BASE/Release" "$DL/Release"
  fetch "$BASE/Release.gpg" "$DL/Release.gpg"
  gpgv --keyring "$DL/key.gpg" "$DL/Release.gpg" "$DL/Release" 2>/dev/null ||
    { cli_error "Cannot verify Release with NVIDIA's archive key"; exit 1; }
fi
want=$(awk '/^SHA256:/ {s=1; next} /^[^ ]/ {s=0} s && $3 == "Packages.gz" {print $1; exit}' "$DL/Release")
[ -n "$want" ] || { cli_error "The signed Release file lists no Packages.gz"; exit 1; }
fetch "$BASE/Packages.gz" "$DL/Packages.gz"
echo "$want  $DL/Packages.gz" | sha256sum -c --quiet - || { cli_error "Packages.gz differs from the signed Release file"; exit 1; }
gzip -dc "$DL/Packages.gz" > "$DL/Packages"

# NVIDIA's packages carry a Debian revision (595.112.07-1). Take libcuda1's,
# and every other package at exactly that one.
DEBV=$(awk -v ver="$VER" '/^Package: /{p=$2} /^Version: /{ if (p == "libcuda1" && ($2 == ver || index($2, ver "-") == 1)) print $2 }' "$DL/Packages" | sort -V | tail -1)
[ -n "$DEBV" ] || { cli_error "NVIDIA's archive has no libcuda1 $VER"; exit 1; }

# One line per package at exactly DEBV: name, file, sha256, dependency names.
awk -v ver="$DEBV" '
  function flush() { if (pkg != "" && v == ver) print pkg "\t" file "\t" sha "\t" deps; pkg = v = file = sha = deps = "" }
  /^$/ { flush(); next }
  /^Package: / { pkg = $2 }
  /^Version: / { v = $2; sub(/^[0-9]+:/, "", v) } # an epoch does not change the build
  /^Filename: / { file = $2 }
  /^SHA256: / { sha = $2 }
  /^(Pre-)?Depends: / {
    sub(/^[^:]*: /, ""); n = split($0, a, /[,|]/)
    for (i = 1; i <= n; i++) { d = a[i]; gsub(/\(.*\)/, "", d); gsub(/:any/, "", d); gsub(/ /, "", d); if (d != "") deps = deps " " d }
  }
  END { flush() }' "$DL/Packages" > "$DL/at-version"

pick=""
# Resolve the required packages first. Some archive versions ship nvidia-smi
# in nvidia-driver-cuda, so include that package when this version has it.
for roots in "$SEEDS" nvidia-driver-cuda; do
  queue=$roots
  while [ -n "$queue" ]; do
    # Package names are whitespace-separated. They contain no glob characters.
    # shellcheck disable=SC2086
    set -- $queue
    p=$1; shift; queue="$*"
    case " $pick " in *" $p "*) continue ;; esac
    line=$(awk -F'\t' -v p="$p" '$1 == p' "$DL/at-version" | head -1)
    [ -n "$line" ] || continue
    pick="$pick $p"
    queue="$queue $(printf '%s\n' "$line" | cut -f4)"
  done
done
for s in $SEEDS; do
  case " $pick " in *" $s "*) ;; *) cli_error "NVIDIA's archive has no $s $DEBV"; exit 1 ;; esac
done
# shellcheck disable=SC2086 # one word for each package
COUNT=$(set -- $pick; echo $#)
cli_progress "Downloading and verifying $COUNT NVIDIA packages. Version: $DEBV"
# Packages are kept by checksum, so the same driver for a new kernel downloads
# nothing. Each one is checked against the signed index every time.
KEPT="$BUILD/driver/packages"
mkdir -p "$KEPT"
is_deb() { [ -f "$1" ] && echo "$2  $1" | sha256sum -c --status -; }
: > "$DL/picked"
: > "$DL/curl.conf"
for p in $pick; do
  awk -F'\t' -v p="$p" '$1 == p { print $1 "\t" $2 "\t" $3; exit }' "$DL/at-version" >> "$DL/picked"
done
while IFS="$(printf '\t')" read -r p file sha; do
  case "$sha" in *[!0-9a-f]*) sha="" ;; esac
  [ "${#sha}" -eq 64 ] || { cli_error "The signed index has no checksum for $p"; exit 1; }
  # The name goes into curl's configuration.
  case "$file" in ""|*..*|*[!A-Za-z0-9./_+~:%-]*) cli_error "The signed index has an unexpected file name for $p"; exit 1 ;; esac
  is_deb "$KEPT/$sha.deb" "$sha" || printf 'url = "%s"\noutput = "%s"\n' "$BASE/${file#./}" "$DL/$sha.deb" >> "$DL/curl.conf"
done < "$DL/picked"
# Several at a time. What failed shows in the check below, and the others are
# kept for the next try.
[ ! -s "$DL/curl.conf" ] || curl -fsSL --retry 3 --parallel --parallel-max 4 -K "$DL/curl.conf" || true
while IFS="$(printf '\t')" read -r p file sha; do
  if is_deb "$DL/$sha.deb" "$sha"; then mv -f "$DL/$sha.deb" "$KEPT/$sha.deb"; fi
done < "$DL/picked"
while IFS="$(printf '\t')" read -r p file sha; do
  if ! is_deb "$KEPT/$sha.deb" "$sha"; then
    [ ! -f "$DL/$sha.deb" ] || { cli_error "The package $p differs from the signed index"; exit 1; }
    cli_error "Cannot download the package $p"
    exit 1
  fi
  touch "$KEPT/$sha.deb"
  dpkg-deb -x "$KEPT/$sha.deb" "$WORK/x"
done < "$DL/picked"
# Packages of drivers that nobody built for a while.
find "$KEPT" -type f -mtime +30 -delete

cli_progress "Preparing the driver files"
T="$WORK/tree"
mkdir -p "$T/modules" "$T/lib" "$T/bin" "$T/libexec"
install -m 0644 "$MODS/nvidia.ko" "$MODS/nvidia-uvm.ko" "$T/modules/"
fw=$(find "$WORK/x" -type d -path "*/firmware/nvidia/$VER" | head -1)
[ -n "$fw" ] || { cli_error "firmware-nvidia-gsp has no firmware for $VER"; exit 1; }
# Only what CUDA programs and nvidia-smi use: the driver API, its compilers
# (PTX and NVVM, for programs that compile on the card) and NVML. NVIDIA's
# packages also bring OpenCL, OptiX, video decode, the debugger and older
# compilers, which are left out. LIBS adds more, e.g. LIBS="libnvcuvid".
KEEP="libcuda libnvidia-ml libnvidia-ptxjitcompiler libnvidia-nvvm libnvidia-gpucomp ${LIBS:-}"
for lib in $KEEP; do
  # Libraries keep their symlinks (libcuda.so.1 -> libcuda.so.VER).
  find "$WORK/x" \( -type f -o -type l \) -name "$lib.so*" | sort | while read -r f; do
    [ -e "$T/lib/$(basename "$f")" ] || [ -L "$T/lib/$(basename "$f")" ] || cp -a "$f" "$T/lib/"
  done
done
for lib in libcuda.so.1 libnvidia-ml.so.1; do
  [ -e "$T/lib/$lib" ] || { cli_error "$lib is missing from NVIDIA's packages"; exit 1; }
done
smi=$(find "$WORK/x" -type f -name nvidia-smi | head -1)
if [ -z "$smi" ]; then
  cli_error "nvidia-smi is missing from NVIDIA's packages"
  echo "    Files named like it:" >&2
  find "$WORK/x" -name '*nvidia-smi*' -printf '      %y %p -> %l\n' >&2 || true
  echo "    NVIDIA's nvidia-smi entries:" >&2
  awk -v RS= '/(^|\n)Package: nvidia-smi\n/' "$DL/Packages" | grep -E '^(Version|Depends|Pre-Depends|Recommends|Provides):' | sed 's/^/      /' >&2
  echo "    Packages at $DEBV:" >&2
  cut -f1 "$DL/at-version" | sort -u | tr '\n' ' ' | sed 's/^/      /' >&2; echo >&2
  exit 1
fi
install -m 0755 "$smi" "$T/bin/nvidia-smi"
cc -O2 -Wall -o "$T/libexec/vram-wipe" "$ROOT/images/gpu/vram-wipe.c" -ldl
printf '{"version":1,"vendor":"nvidia","driver":"%s","kernel_sha256":"%s","modules":["modules/nvidia.ko","modules/nvidia-uvm.ko"]}\n' \
  "$VER" "$KSHA" > "$T/driver.json"

# The GSP firmware comes in one file per card generation, and a card loads
# only its own, so each generation gets its own volume. The PCI device ID
# ranges tell gpu.driver "auto" which volume fits a card; a generation not
# listed here gets a volume that claims every card.
ranges() {
  case $1 in
    tu10x) echo '"0x1e00-0x1fff","0x2180-0x21ff"' ;;                 # Turing
    ga10x) echo '"0x2000-0x217f","0x2200-0x2fff"' ;;                 # Ampere and newer
    *) echo "" ;;
  esac
}
NAMES=""
for f in "$fw"/gsp_*.bin; do
  fam=${f##*/gsp_}; fam=${fam%.bin}
  case "$fam" in *[!a-z0-9]*|"") cli_error "The firmware file $f has an unknown name"; exit 1 ;; esac
  FT="$WORK/tree-$fam"
  rm -rf "$FT"
  cp -al "$T" "$FT"
  mkdir -p "$FT/firmware/nvidia/$VER"
  # Other files there (not gsp_*) belong to every generation.
  find "$fw" -maxdepth 1 -type f ! -name 'gsp_*.bin' -exec cp -a {} "$FT/firmware/nvidia/$VER/" \;
  cp -a "$f" "$FT/firmware/nvidia/$VER/"
  r=$(ranges "$fam")
  devs=""
  [ -z "$r" ] || devs=",\"devices\":[$r]"
  printf '{"vendor":"nvidia","version":"%s","revision":%d,"kernel_sha256":"%s"%s}' "$VER" "$REVISION" "$KSHA" "$devs" > "$WORK/driver-meta-$fam.json"
  cli_progress "Building the driver volume for $fam cards"
  SCURO_VOLUME_DRIVER="$WORK/driver-meta-$fam.json" sh "$ROOT/images/build-volume.sh" "$NAME-$fam" "$FT" $INSTALL
  NAMES="$NAMES $NAME-$fam"
done
[ -n "$NAMES" ] || { cli_error "There are no GSP firmware files for $VER"; exit 1; }
rm -rf "$WORK/x" "$WORK/dl"
