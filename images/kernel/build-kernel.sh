#!/bin/sh
# Build a Scuro guest kernel from the fragments in this directory.
# Usage: build-kernel.sh cpu|gpu|gpu-amd [VERSION] [--arch x86|arm64] [--no-verify]
#        build-kernel.sh cpu|gpu|gpu-amd --current BUILD [--offline]
#        build-kernel.sh cpu|gpu|gpu-amd --newest
#   VERSION  a kernel version such as 6.18.5; default is the newest release of $series
#   --current  only check a finished build directory: exit 0 if a new build would have the same
#            kernel version and options, 3 if not. Needs curl.
#   --newest   only print the newest release of $series. Needs curl.
#   --arch     build for another architecture than that of this computer. ARM has only the cpu
#            kernel. Needs the cross compiler of the distribution (gcc-aarch64-linux-gnu on Debian).
#   --offline  do not ask kernel.org for the newest version. Compare the series and the options only.
# Needs: curl, gpg, tar, xz, gcc, make, flex, bison, bc, libelf and openssl headers, zstd.
# Output: ~/scuro-kernel/vmlinuz-KIND, or vmlinuz-KIND-ARCH with --arch; each source, output and key is retained in out/.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
# Installed, the kernel directory and packaging/ are side by side. In a checkout,
# packaging/ is two levels up.
if [ -f "$here/../packaging/ui.sh" ]; then
  # shellcheck source=../../packaging/ui.sh
  . "$here/../packaging/ui.sh"
else
  # shellcheck source=../../packaging/ui.sh
  . "$here/../../packaging/ui.sh"
fi
kind=${1:?usage: build-kernel.sh cpu|gpu|gpu-amd [VERSION] [--no-verify]}
shift
host=$(uname -m)
case $host in x86_64) host=x86 ;; aarch64) host=arm64 ;; esac
version=; verify=1; current=; offline=0; newest=0; arch=$host
if [ "${1:-}" = --current ]; then
  current=$(cd "${2:?usage: build-kernel.sh KIND --current BUILD}" && pwd)
  shift 2
  if [ "${1:-}" = --offline ]; then offline=1; shift; fi
elif [ "${1:-}" = --newest ]; then
  newest=1; shift
fi
# The longterm (LTS) series that Scuro is tested with. Test a new series before changing it.
series=6.18
while [ "$#" -gt 0 ]; do
  case $1 in
    --no-verify) verify=0 ;;
    --arch) arch=${2:?usage: build-kernel.sh KIND --arch x86|arm64}; shift ;;
    *) version=$1 ;;
  esac
  shift
done
case $kind in cpu|gpu|gpu-amd) ;; *) cli_error "The kernel kind must be cpu, gpu or gpu-amd"; exit 2 ;; esac
case $arch in
  x86) image=arch/x86/boot/bzImage; cross=x86_64-linux-gnu- ;;
  arm64) image=arch/arm64/boot/Image.gz; cross=aarch64-linux-gnu- ;;
  *) cli_error "The architecture must be x86 or arm64"; exit 2 ;;
esac
if [ "$arch" = arm64 ] && [ "$kind" != cpu ]; then
  cli_error "Scuro has no GPU kernel for ARM. Use cpu"; exit 2
fi
# name: what this build is called in the work directory.
name=$kind
if [ "$arch" != "$host" ]; then
  name=$kind-$arch
  CROSS_COMPILE=${CROSS_COMPILE:-$cross}
fi
export ARCH="$arch" CROSS_COMPILE="${CROSS_COMPILE:-}"
work=${SCURO_KERNEL_DIR:-$HOME/scuro-kernel}
mkdir -p "$work/out"
cd "$work"

newest_version() {
  curl -fsS --connect-timeout 10 --max-time 30 https://www.kernel.org/releases.json | tr -d ' \n' |
    grep -o '"moniker":"longterm","version":"[^"]*"' | sed 's/.*"version":"\([^"]*\)"/\1/' |
    grep "^$(printf '%s' "$series" | sed 's/\./\\./g')\." | sort -V | tail -1
}
if [ "$newest" = 1 ]; then
  version=$(newest_version)
  [ -n "$version" ] || { cli_error "Cannot find a longterm release of Linux $series on kernel.org"; exit 1; }
  echo "$version"
  exit 0
fi
if [ -n "$current" ]; then
  built=$(sed 's/-.*//' "$current/include/config/kernel.release")
  if [ "$offline" = 1 ]; then
    case $built in "$series".*) version=$built ;; *) echo "Linux $series replaces $built"; exit 3 ;; esac
  else
    version=$(newest_version)
    [ -n "$version" ] || { cli_error "Cannot find a longterm release of Linux $series on kernel.org"; exit 1; }
  fi
  if [ "$built" != "$version" ]; then echo "Linux $version replaces $built"; exit 3; fi
  # The order of the options does not change the kernel.
  options=$(sh "$here/check-config.sh" --fragment "${version%%.*}" "$kind" "$arch" | LC_ALL=C sort)
  if [ "$options" != "$(LC_ALL=C sort "$current/fragment.config" 2>/dev/null)" ]; then
    echo "The $kind kernel options changed"; exit 3
  fi
  if [ "$offline" = 1 ]; then echo "The options of Linux $version are unchanged"; exit 0; fi
  echo "Linux $version is the newest $series release and its options are unchanged"
  exit 0
fi

missing=""
need() { command -v "$1" >/dev/null 2>&1 || missing="$missing $1"; }
for t in curl tar xz gcc make flex bison bc zstd "${CROSS_COMPILE}gcc"; do need "$t"; done
[ "$verify" = 0 ] || need gpg
if [ -n "$missing" ]; then
  cli_error "Cannot find these programs:$missing"
  cli_hint "Install the packages that give these programs"
  exit 1
fi

if [ -z "$version" ]; then
  cli_progress "Finding the newest Linux $series release on kernel.org"
  version=$(newest_version)
  [ -n "$version" ] || { cli_error "Cannot find a longterm release of Linux $series on kernel.org"; exit 1; }
fi
case "$version" in ''|*[!0-9.]*|.*|*..*|*.) cli_error "The kernel version $version is not valid"; exit 2;; esac
major=${version%%.*}
base=https://cdn.kernel.org/pub/linux/kernel/v$major.x
tarball=linux-$version.tar.xz
download=$(mktemp -d "$work/.kernel-download.XXXXXXXX")
trap 'rm -rf -- "$download"' EXIT
if [ "$verify" = 1 ]; then
  cli_progress "Verifying Linux $version with its kernel.org signature"
  curl -fsSL -o "$download/source.sign" "$base/linux-$version.tar.sign"
  export GNUPGHOME="$work/gnupg"; mkdir -p "$GNUPGHOME"; chmod 700 "$GNUPGHOME"
  gpg --quiet --auto-key-locate wkd --locate-keys torvalds@kernel.org gregkh@kernel.org >/dev/null 2>&1 ||
    { cli_error "Cannot get the kernel.org signing keys. The build needs access to kernel.org"; exit 1; }
else
  cli_warn "The kernel source is not verified. --no-verify skips the kernel.org signature"
fi

# The release signing keys of Linus Torvalds and Greg Kroah-Hartman. The key
# directory of kernel.org gives the keys, and only these two count.
SIGNERS="ABAF11C65A2970B130ABE3C479BE3E4300411886 647F28654894E3BD457199BE38DBBDC86092693E"

# Unpack the archive once. The signature is of the tar file, and the sources
# come from the same file that was checked.
verify_source() {
  xz -T0 -dc "$1" >"$download/source.tar" || return
  if [ "$verify" = 1 ]; then
    : >"$download/verify.status"
    gpg --quiet --status-file "$download/verify.status" --verify "$download/source.sign" "$download/source.tar" 2>"$download/verify.log" || return
    # The last field of VALIDSIG is the fingerprint of the main key.
    signer=$(awk '$2 == "VALIDSIG" {print $NF}' "$download/verify.status")
    case " $SIGNERS " in *" ${signer:-none} "*) return 0 ;; esac
    echo "The signature is from the key ${signer:-unknown}, not from Linus Torvalds or Greg Kroah-Hartman" >>"$download/verify.log"
    return 1
  fi
}

if [ ! -f "$tarball" ] || ! verify_source "$tarball" 2>/dev/null; then
  cli_progress "Downloading Linux $version"
  curl -fsSL -o "$download/$tarball" "$base/$tarball"
  if ! verify_source "$download/$tarball"; then
    cli_error "Cannot verify the downloaded Linux $version archive"
    if [ -f "$download/verify.log" ]; then sed 's/^/    /' "$download/verify.log" >&2; fi
    exit 1
  fi
  mv -f -- "$download/$tarball" "$tarball"
fi
SIGNATURE=Verified
[ "$verify" = 1 ] || SIGNATURE=Off

# Each build owns its source/output and module signing key. Never erase out/gpu.
generation=$(mktemp -d "$work/out/$name-$version.XXXXXXXX")
src=$generation/source
mkdir "$src"
tar -xf "$download/source.tar" -C "$src" --strip-components=1
rm -f "$download/source.tar"
out=$generation/build

cli_progress "Verifying the $kind configuration"
# The check lists options this kernel version does not have. The list stays
# with the build.
sh "$here/check-config.sh" "$src" "$kind" "$out" "$arch" >"$generation/config-check.txt" || {
  cli_error "Cannot use the $kind configuration. Some options differ from the fragments"
  grep -v '^FAIL:' "$generation/config-check.txt" | sed 's/^/    /' >&2
  exit 1
}

cli_progress "Building Linux $version. Log: $generation/build.log"
export KBUILD_BUILD_TIMESTAMP="1970-01-01" KBUILD_BUILD_USER=scuro KBUILD_BUILD_HOST=scuro
targets=${image##*/}
case $kind in gpu*) targets="$targets modules" ;; esac # modules: Module.symvers for the NVIDIA build
make -C "$src" O="$out" -j"$(nproc)" $targets >"$generation/build.log" 2>&1 ||
  { cli_error "Cannot build Linux $version. Log: $generation/build.log"; grep -iE "error|\*\*\*|undefined|No such" "$generation/build.log" | head -15 | sed 's/^/    /' >&2; exit 1; }
# Keep a copy of the kernel this build replaces before updating $work/vmlinuz-$name.
if [ -e "$work/vmlinuz-$name" ]; then
  oldsum=$(sha256sum "$work/vmlinuz-$name" | cut -d' ' -f1)
  old="$work/out/preserved-$name-$oldsum"
  if [ ! -e "$old" ]; then cp "$work/vmlinuz-$name" "$old"; fi
  [ "$(sha256sum "$old" | cut -d' ' -f1)" = "$oldsum" ] || { cli_error "Cannot keep a copy of the old kernel. The copy in $old differs from it"; exit 1; }
fi
cp "$out/$image" "$generation/vmlinuz"
cp "$generation/vmlinuz" "$generation/.selected"
mv "$generation/.selected" "$work/vmlinuz-$name"
printf '%s\n' "$out" > "$work/out/.latest-$name"
mv -f "$work/out/.latest-$name" "$work/out/latest-$name"
# scuro kernel build reads out/latest-$name (written above) to find the build to sign.
cli_ok "Built Linux $version for $name"
cli_rows Kernel "$work/vmlinuz-$name" \
  Size "$(cli_size "$(stat -c %s "$work/vmlinuz-$name")")" \
  SHA-256 "$(sha256sum "$work/vmlinuz-$name" | cut -d' ' -f1)" \
  Signature "$SIGNATURE" \
  Source "$src" \
  Output "$out"
if [ "$kind" = gpu-amd ]; then
  cli_warn "The gpu-amd kernel is a draft. No image can load its signed amdgpu module and firmware yet"
fi
