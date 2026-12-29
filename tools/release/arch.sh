# shellcheck shell=sh
# The architecture that a release is built for. Source this file: it reads
# GOARCH, amd64 or arm64, and takes that of this computer without it.
# A build machine can make the release of the other architecture, so the publisher keys
# stay on one machine: Go compiles for both, and Linux runs the few programs of the
# release that the build itself needs with QEMU's user mode emulation. Export GOARCH for
# the whole build, because scuro build compiles the agent of the image too.
#
#   ARCH       amd64 or arm64
#   ARCHIVE    file name of the release archive
case "$(uname -m)" in
  x86_64) HOST_ARCH=amd64 ;;
  aarch64) HOST_ARCH=arm64 ;;
  *) HOST_ARCH= ;;
esac
ARCH=${GOARCH:-$HOST_ARCH}
# shellcheck disable=SC2034 # the scripts that source this file use ARCHIVE
case "$ARCH" in
  amd64) ARCHIVE=scuro-cpu-x86_64.tar.gz HANDLER=qemu-x86_64 ;;
  arm64) ARCHIVE=scuro-cpu-arm64.tar.gz HANDLER=qemu-aarch64 ;;
  *) echo "GOARCH must be amd64 or arm64, not ${ARCH:-$(uname -m)}" >&2; exit 2 ;;
esac
export GOARCH="$ARCH"
if [ "$ARCH" != "$HOST_ARCH" ] && [ ! -e "/proc/sys/fs/binfmt_misc/$HANDLER" ]; then
  echo "This computer cannot run $ARCH programs. Install qemu-user-static, or qemu-user-binfmt on newer distributions" >&2
  exit 1
fi
