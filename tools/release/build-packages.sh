#!/bin/sh
# Build .deb, .rpm and Arch packages from the release archive that
# tools/release/package-release.sh produced. The archive is the verified, reproducible
# source of truth; this script only re-lays its files out for a package manager.
#
#   sh tools/release/build-packages.sh ARCHIVE.tar.gz OUTDIR
#
# Needs nfpm (build machine only) and veritysetup on PATH. The
# package installs two public keys as trusted publishers. They default to the
# release keys in packaging/keys. To select different publisher keys, set:
#   SCURO_PKG_KERNEL_PUB  kernel release publisher key (.pub)
#   SCURO_PKG_IMAGE_PUB   image publisher key (.pub, with its scope line)
# SOURCE_DATE_EPOCH fixes file times so equal inputs give equal packages.
# GOARCH=arm64 builds the packages for 64-bit ARM (arch.sh).
set -eu
umask 022
export PATH="${PATH:-/usr/bin:/bin}:/usr/local/sbin:/usr/sbin:/sbin"

[ "$#" -eq 2 ] || { echo "Usage: sh tools/release/build-packages.sh ARCHIVE.tar.gz OUTDIR" >&2; exit 2; }
archive=$(realpath -e -- "$1")
out=$(realpath -m -- "$2")
keys=$(cd "$(dirname "$0")/../../packaging/keys" && pwd)
SCURO_PKG_KERNEL_PUB=${SCURO_PKG_KERNEL_PUB:-$keys/kernel-publisher.pub}
SCURO_PKG_IMAGE_PUB=${SCURO_PKG_IMAGE_PUB:-$keys/image-publisher.pub}
for key in "$SCURO_PKG_KERNEL_PUB" "$SCURO_PKG_IMAGE_PUB"; do
  if ! grep -qs '^scuro-image-pubkey-v2 ' "$key"; then
    echo "Missing hybrid publisher key: $key. See packaging/keys/README.md." >&2
    exit 1
  fi
done
kpub=$(realpath -e -- "$SCURO_PKG_KERNEL_PUB")
ipub=$(realpath -e -- "$SCURO_PKG_IMAGE_PUB")
command -v nfpm >/dev/null || { echo "nfpm not found. Install a pinned release from github.com/goreleaser/nfpm" >&2; exit 1; }
repo=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=arch.sh
. "$repo/tools/release/arch.sh"
mkdir -p "$out"
if [ -n "$(ls -A -- "$out")" ]; then
  echo "Package output directory is not empty: $out. Choose a new directory." >&2
  exit 1
fi

work=$(mktemp -d)
outputs=$(mktemp -d -- "$(dirname "$out")/.scuro-packages.XXXXXXXX")
trap 'rm -rf -- "$work" "$outputs"' EXIT
# Copy only fixed regular payload files. The archive supplies no executable,
# systemd unit, hook, symlink or release metadata to the package builder.
src="$work/release"
install -m 0644 "$archive" "$outputs/$ARCHIVE"
python3 "$repo/tools/release/extract-package-payload.py" "$outputs/$ARCHIVE" "$src"
make -C "$repo" build
mkdir "$work/kernel-keys" "$work/image-keys"
install -m 0644 "$kpub" "$work/kernel-keys/scuro-release.pub"
install -m 0644 "$ipub" "$work/image-keys/scuro-release.pub"
if ! "$repo/bin/scuro-helper" verify-release -build \
  -kernel-keys "$work/kernel-keys" -image-keys "$work/image-keys" "$src"; then
  echo "The CPU kernel or Debian image failed verification. Check the archive and the two package publisher keys." >&2
  exit 1
fi
# A release image must carry the same guest agent and workload as the checkout.
dump.erofs --cat --path=/usr/lib/scuro/agent "$src/debian/root.raw" > "$work/agent"
dump.erofs --cat --path=/etc/scuro/workload.json "$src/debian/root.raw" > "$work/workload.json"
if ! cmp -s "$work/agent" "$repo/bin/scuro-agent" ||
   ! cmp -s "$work/workload.json" "$repo/images/debian/workload.json"; then
  echo "The Debian image differs from this checkout. Rebuild it before packaging." >&2
  exit 1
fi
stage="$work/stage"
mkdir -p "$stage/bin" "$stage/libexec/kernel" "$stage/libexec/packaging" "$stage/libexec/images/gpu" \
  "$stage/systemd" "$stage/completions" "$stage/doc" \
  "$stage/share/release" "$stage/share/policies" "$stage/share/keys" "$stage/share/images/workbench" "$stage/share/images/base"

install -m 0755 "$repo"/bin/scuro "$repo"/bin/scuro-helper "$repo"/bin/scuro-agent "$stage/bin/"
for hook in preinstall postinstall preremove; do
  install -m 0755 "$repo/packaging/nfpm/scripts/$hook.sh" "$stage/libexec/package-$hook"
done
sed 's|/usr/local/libexec/scuro|/usr/libexec/scuro|' "$repo/packaging/gpu-host.sh" > "$stage/libexec/gpu-host.sh"
chmod 0755 "$stage/libexec/gpu-host.sh"
install -m 0644 "$repo/packaging/host-setup.sh" "$stage/libexec/"
install -m 0644 "$repo"/images/kernel/*.config "$repo"/images/kernel/cmdline.txt "$stage/libexec/kernel/"
install -m 0755 "$repo"/images/kernel/*.sh "$stage/libexec/kernel/"
# scuro gpu setup: the driver volume build, in the source folder's layout.
install -m 0644 "$repo/packaging/ui.sh" "$stage/libexec/packaging/"
install -m 0755 "$repo/images/build-volume.sh" "$stage/libexec/images/"
install -m 0755 "$repo/images/gpu/build-driver.sh" "$repo/images/gpu/build-nvidia-modules.sh" "$stage/libexec/images/gpu/"
install -m 0644 "$repo/images/gpu/vram-wipe.c" "$stage/libexec/images/gpu/"

# Units: the same files as a source install, with paths moved to /usr. Host
# values come from /etc/scuro/helper.env and the firewall drop-in, which the
# post-install script writes with packaging/host-setup.sh.
for u in "$repo"/packaging/systemd/*; do
  sed -e 's|/usr/local/bin|/usr/bin|g' -e 's|/usr/local/libexec|/usr/libexec|g' "$u" > "$stage/systemd/$(basename "$u")"
done
if grep -n '/usr/local' "$stage"/systemd/*; then
  echo "A unit still has a placeholder or source-install path (shown above)" >&2; exit 1
fi

for shell in bash zsh fish; do
  "$repo/bin/scuro" completion "$shell" > "$stage/completions/scuro.$shell"
done
# GPU passthrough is only for x86-64, and an ARM kernel can lack its module.
{ echo vhost_vsock; [ "$ARCH" = arm64 ] || echo vfio-pci; } > "$stage/modules-load.conf"
cp "$src/cpu.tar" "$stage/share/release/cpu.tar"
cp -R "$src/debian" "$stage/share/release/debian"
install -m 0644 "$repo/images/debian/policy.json" "$stage/share/policies/debian.json"
# For scuro build -dry-run without a checkout: the recipes and the pinned versions.
for recipe in base workbench; do
  install -m 0644 "$repo/images/$recipe/spec.json" "$repo/images/$recipe/workload.json" \
    "$repo/images/$recipe/policy.json" "$stage/share/images/$recipe/"
done
( cd "$repo" && GOARCH='' go run ./tools/release/image-defaults images/mkosi/mkosi.conf ) > "$stage/share/images/defaults.json"
install -m 0644 "$repo/packaging/apparmor/swtpm-scuro" "$stage/share/apparmor-swtpm"
install -m 0644 "$work/kernel-keys/scuro-release.pub" "$stage/share/keys/kernel-scuro-release.pub"
install -m 0644 "$work/image-keys/scuro-release.pub" "$stage/share/keys/image-scuro-release.pub"
sh "$repo/tools/release/stage-licenses.sh" "$stage/share/licenses"
# The guides, for scuro help guide NAME and for reading offline.
install -m 0644 "$repo"/docs/*.md "$stage/doc/"
install -m 0644 "$repo/VERSION" "$stage/share/VERSION"
install -m 0644 "$repo"/packaging/nfpm/arch/*.hook "$stage/"

version=$(sed 's/^v//' "$repo/VERSION")
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"
# Fix every staged file and directory time so no package records the build time.
find "$stage" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
cd "$repo"
# nfpm does not expand variables in content paths and dependencies, so fill them in here.
case "$ARCH" in
  amd64) qemu_deb=qemu-system-x86 qemu_rpm=qemu-system-x86-core qemu_arch=qemu-system-x86 ;;
  arm64) qemu_deb=qemu-system-arm qemu_rpm=qemu-system-aarch64-core qemu_arch=qemu-system-aarch64 ;;
esac
sed -e "s|\${SCURO_STAGE}|$stage|g" -e "s|\${SCURO_ARCH}|$ARCH|g" -e "s|\${SCURO_QEMU_DEB}|$qemu_deb|g" \
  -e "s|\${SCURO_QEMU_RPM}|$qemu_rpm|g" -e "s|\${SCURO_QEMU_ARCH}|$qemu_arch|g" packaging/nfpm/nfpm.yaml > "$work/nfpm.yaml"
# An alpha must sort before the final release: 0.1.0~alpha.1 for dpkg and rpm,
# and 0.1.0alpha.1 for pacman, which does not know the tilde.
for fmt in deb rpm archlinux; do
  case "$fmt" in
    archlinux) SCURO_VERSION=$(printf '%s' "$version" | tr -d '-') ;;
    *) SCURO_VERSION=$(printf '%s' "$version" | tr '-' '~') ;;
  esac
  export SCURO_VERSION
  nfpm package -f "$work/nfpm.yaml" -p "$fmt" -t "$outputs"
done
# GitHub publishes a "~" in a file name as ".". Use that name before the checksums.
( cd "$outputs" && for f in *~*; do
  [ ! -e "$f" ] || mv -T -- "$f" "$(printf '%s' "$f" | tr '~' '.')"
done )
( cd "$outputs" && sha256sum -- scuro[-_]* > SHA256SUMS )
chmod 0755 "$outputs"
mv -T -- "$outputs" "$out"
cat "$out/SHA256SUMS"
