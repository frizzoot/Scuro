#!/bin/sh
# Build the prebuilt CPU install archive from signed, qualified inputs.
# GOARCH=arm64 builds the archive for 64-bit ARM (arch.sh).
set -eu

# Debian's normal-user SSH PATH can omit packaged tools such as veritysetup.
export PATH="${PATH:-/usr/bin:/bin}:/usr/local/sbin:/usr/sbin:/sbin"

if [ "$#" -ne 3 ]; then
  echo "Usage: sh tools/release/package-release.sh CPU_BUNDLE DEBIAN_IMAGE_DIR OUTPUT.tar.gz" >&2
  exit 2
fi
cpu=$(realpath -e -- "$1")
debian=$(realpath -e -- "$2")
archive=$(realpath -m -- "$3")
repo=$(cd "$(dirname "$0")/../.." && pwd)
cd "$repo"
# shellcheck source=arch.sh
. tools/release/arch.sh
if [ "$(basename "$archive")" != "$ARCHIVE" ]; then
  echo "The $ARCH release archive must be named $ARCHIVE" >&2
  exit 2
fi

if [ -e "$archive" ] || [ -L "$archive" ]; then
  echo "Release output already exists: $archive" >&2
  exit 1
fi

kernel_pub=${SCURO_RELEASE_KERNEL_PUB:-packaging/keys/kernel-publisher.pub}
image_pub=${SCURO_RELEASE_IMAGE_PUB:-packaging/keys/image-publisher.pub}
for key in "$kernel_pub" "$image_pub"; do
  if ! grep -qs '^scuro-image-pubkey-v2 ' "$key"; then
    echo "Missing hybrid publisher key: $key. See packaging/keys/README.md." >&2
    exit 1
  fi
done

umask 022
make bin/scuro bin/scuro-helper bin/scuro-agent build/image-defaults.json
stage=$(mktemp -d -- "$(dirname "$archive")/.scuro-release.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
root="$stage/scuro"
mkdir -p "$root/bin" "$root/release/debian" "$root/packaging/apparmor" \
  "$root/packaging/systemd" "$root/packaging/keys" "$root/images/kernel"
install -m 0755 bin/scuro bin/scuro-helper bin/scuro-agent "$root/bin/"
install -m 0755 packaging/install.sh packaging/uninstall.sh packaging/gpu-host.sh "$root/packaging/"
install -m 0644 packaging/host-setup.sh packaging/ui.sh "$root/packaging/"
install -m 0644 packaging/apparmor/swtpm-scuro "$root/packaging/apparmor/"
install -m 0644 packaging/systemd/scuro* "$root/packaging/systemd/"
install -m 0644 packaging/keys/README.md "$root/packaging/keys/"
install -m 0644 "$kernel_pub" "$root/packaging/keys/kernel-publisher.pub"
install -m 0644 "$image_pub" "$root/packaging/keys/image-publisher.pub"
install -m 0644 images/kernel/*.config images/kernel/cmdline.txt "$root/images/kernel/"
install -m 0755 images/kernel/*.sh "$root/images/kernel/"
mkdir -p "$root/images/gpu"
install -m 0755 images/build-volume.sh "$root/images/"
install -m 0755 images/gpu/build-driver.sh images/gpu/build-nvidia-modules.sh "$root/images/gpu/"
install -m 0644 images/gpu/vram-wipe.c "$root/images/gpu/"
sh tools/release/stage-licenses.sh "$root/licenses"
install -m 0644 VERSION CHANGELOG.md "$root/"
# Ship the linked user guides together. Take only tracked builder inputs so
# generated roots and local build caches stay outside the release.
git ls-files -z -- docs SECURITY.md skills/scuro \
  images/mkosi images/base images/debian images/workbench > "$stage/builder-files"
tar --null -T "$stage/builder-files" -cf "$stage/builder.tar"
tar -C "$root" -xf "$stage/builder.tar"
install -m 0644 build/image-defaults.json "$root/images/defaults.json"
install -m 0644 "$cpu" "$root/release/cpu.tar"
for name in manifest.json manifest.sig vmlinuz root.raw; do
  install -m 0644 "$debian/$name" "$root/release/debian/$name"
done
bin/scuro policy check "$root/images/debian/policy.json"
mkdir -p "$stage/verify/kernel" "$stage/verify/image"
cp "$root/packaging/keys/kernel-publisher.pub" "$stage/verify/kernel/publisher.pub"
cp "$root/packaging/keys/image-publisher.pub" "$stage/verify/image/publisher.pub"
bin/scuro-helper verify-release -build \
  -kernel-keys "$stage/verify/kernel" -image-keys "$stage/verify/image" "$root/release"
sh tools/release/check-numbers.sh "$root/release/cpu.tar" "$root/release/debian"

# The image must contain the same agent and machine workload this checkout ships.
dump.erofs --cat --path=/usr/lib/scuro/agent "$root/release/debian/root.raw" > "$stage/agent"
dump.erofs --cat --path=/etc/scuro/workload.json "$root/release/debian/root.raw" > "$stage/workload.json"
if ! cmp -s "$stage/agent" "$root/bin/scuro-agent" ||
   ! cmp -s "$stage/workload.json" images/debian/workload.json; then
  echo "The debian image differs from this build. Rebuild the shipped debian spec from this checkout." >&2
  exit 1
fi

# Fixed metadata and gzip header. Count the whole archive, before publishing it.
tar -C "$stage" --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
  -I 'gzip -n -9' -cf "$stage/package.tar.gz" scuro
size=$(wc -c < "$stage/package.tar.gz")
if [ "$size" -ge 50000000 ]; then
  printf 'Warning: the CPU release archive is %s bytes. The development target is under 50 MB.\n' "$size" >&2
fi
ln -T -- "$stage/package.tar.gz" "$archive"
printf 'CPU release archive: %s bytes\n' "$size"
sha256sum -- "$archive"
