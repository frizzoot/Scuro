#!/bin/sh
# Host setup after the package files are in place. Safe to run again.
set -eu
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

SHARE=/usr/share/scuro
ETC=/etc/scuro
SCURO=/usr/bin/scuro
HELPER=/usr/bin/scuro-helper
SYSTEMD_DIR=/run/systemd/system

note() { printf 'scuro: %s\n' "$*"; }
fail() { printf 'scuro: %s\n' "$*" >&2; exit 1; }

# dpkg runs this when the new package refused to replace this one, such as
# while VMs run. Without the upgrade guard nothing on the host has changed.
if [ "${1:-}" = abort-upgrade ] && [ ! -d /run/scuro-upgrade-package ]; then
  exit 0
fi

# Package configuration can be retried without running the pre-install hook.
/usr/libexec/scuro/package-preinstall

# Shared host setup: the same functions the source installer uses.
SU=
# shellcheck source=../../host-setup.sh
. /usr/libexec/scuro/host-setup.sh

SCURO_UID=$(setup_service_user) || fail "Could not set up the scuro service user"

"$HELPER" repair-disk-permissions ||
  fail "Could not make installed disk templates private. Inspect /var/lib/scuro/images, then retry."

# Host-specific settings for the helper and firewall units.
if ! getent group kvm >/dev/null; then
  # Minimal containers and chroots can lack the group normally set up by udev.
  [ ! -c /dev/kvm ] || fail "The kvm group is missing. Repair the host's udev and QEMU setup, then retry the package install."
  groupadd --system kvm || fail "Could not create the system kvm group. Check the host's group database."
fi
KVM_GID=$(getent group kvm | cut -d: -f3 || true)
[ -n "$KVM_GID" ] || fail "Could not read the kvm group. Check: getent group kvm"
QEMU_PROGRAM=$(qemu_program)
QEMU=$(trusted_tool "$QEMU_PROGRAM") || fail "$QEMU_PROGRAM was not found in a root-owned system directory"
NFT=$(trusted_tool nft) || fail "nft was not found in a root-owned system directory"
setup_unit_settings "$SCURO_UID" "$KVM_GID" "$QEMU" "$NFT" || fail "Could not write the unit settings in /etc/scuro"

rm -rf -- "$ETC"/.package.*  # left behind by an install that was cut off
TMP=$(mktemp -d "$ETC/.package.XXXXXXXX")
trap 'rm -rf -- "$TMP"' EXIT
setup_release_keys "$SHARE/keys/kernel-scuro-release.pub" "$SHARE/keys/image-scuro-release.pub" >/dev/null ||
  fail "The Scuro release keys in $ETC are not ready"

# On first install, allow the person who ran the package manager through sudo.
setup_users "$SCURO" "${SUDO_UID:-0}" || exit 1
if [ "${SUDO_UID:-0}" = 0 ]; then
  note "To let a user run Scuro, run: sudo scuro user add NAME"
fi

# Use the setting that the daemon really has, also from drop-in files of the host.
PEERS=0
if [ -d "$SYSTEMD_DIR" ]; then
  systemctl daemon-reload
  EXEC=$(systemctl show scuro.service -p ExecStart --value) || fail "Could not read the Scuro unit. Inspect: systemctl cat scuro"
  DAEMON_ARGS=$(printf '%s\n' "$EXEC" | sed -n 's/.*argv\[\]=\([^;]*\);.*/\1/p')
  [ -n "$DAEMON_ARGS" ] || fail "Could not read the Scuro service command. Inspect: systemctl cat scuro"
  PEERS=$(printf '%s\n' "$DAEMON_ARGS" | awk '{ for (i=1; i<=NF; i++) {
    if ($i ~ /^--?peers(=(1|t|T|TRUE|true|True))?$/) peer=1
    if ($i ~ /^--?peers=(0|f|F|FALSE|false|False)$/) peer=0
  }} END { print peer + 0 }')
fi

# An offline upgrade cannot read the effective service settings. Keep its
# existing firewall, and only generate the defaults for a new installation.
if [ -d "$SYSTEMD_DIR" ] || [ ! -e "$ETC/firewall.nft" ]; then
  LIVE=0
  [ ! -d "$SYSTEMD_DIR" ] || LIVE=1
  setup_firewall "$SCURO" "$SCURO_UID" "$PEERS" "$NFT" "$LIVE" "$TMP" || exit 1
fi

# Signed CPU kernel and Debian image from the package, verified by the helper
# against the keys above. An existing selection or image is kept.
install -d -m 0755 /var/lib/scuro
KEPT=0
if [ -e /var/lib/scuro/kernels/cpu/current.json ] || [ -L /var/lib/scuro/kernels/cpu/current.json ]; then
  KEPT=1
  "$SCURO" kernel verify -installed cpu >/dev/null ||
    fail "The selected CPU kernel failed verification. Inspect: scuro kernel verify -installed -details cpu"
else
  "$SCURO" kernel install cpu < "$SHARE/release/cpu.tar" ||
    fail "the packaged CPU kernel did not verify. Check /etc/scuro/kernel-keys"
fi
DEBIAN=/var/lib/scuro/images/debian
if [ ! -e "$DEBIAN" ] && [ ! -L "$DEBIAN" ]; then
  tar -C "$SHARE/release/debian" -cf "$TMP/debian.tar" manifest.json manifest.sig vmlinuz root.raw
  "$HELPER" publish-image -name debian -create-only < "$TMP/debian.tar" ||
    fail "could not publish the packaged Debian image. Check /etc/scuro/image-keys"
  echo "OK: Installed the image debian"
fi
setup_debian_policy "$SHARE/policies/debian.json" >/dev/null || fail "Could not install the Debian policy"

# swtpm's AppArmor profile (Ubuntu and Debian) must allow Scuro's VM directories.
setup_swtpm_apparmor "$SHARE/apparmor-swtpm" ||
  note "could not reload the swtpm AppArmor profile: apparmor_parser -r /etc/apparmor.d/usr.bin.swtpm"

# Services. Without a running systemd (chroot, container build) stop here.
if [ -d "$SYSTEMD_DIR" ]; then
  modprobe vhost_vsock >/dev/null 2>&1 || true
  modprobe vfio-pci >/dev/null 2>&1 || true
  /usr/libexec/scuro/package-preinstall
  setup_services "$PEERS" ||
    fail "The services did not start. See: sudo journalctl -u scuro-firewall -u scuro-helper -u scuro -n 30"
  setup_wait_ready "$SCURO" ||
    fail "The services did not become ready. See: sudo journalctl -u scuro-firewall -u scuro-helper -u scuro -n 30"
  "$SCURO" image check debian ||
    fail "Debian image verification failed. Check sudo scuro image check debian, restore the trusted image or its publisher key, then retry the same package."
else
  note "When services start on the target host, verify the installed image with: sudo scuro image check debian"
fi
# A package manager does not always wait until its files are on the disk.
sync -f /usr/bin "$ETC" /var/lib/scuro ||
  fail "Could not write the installed files to the disk. Check the disk, then retry the same package install"
# Data that a source or archive install kept belongs to the package from now on. This
# record also says that the install was finished, so it comes last.
setup_owner package || fail "Could not write /etc/scuro/installer"
if [ -d /run/scuro-upgrade-package ]; then
  rmdir /run/scuro-upgrade-package
fi
rm -f /var/lib/scuro/install-unfinished
sync -f /var/lib/scuro
if [ "${1:-}" = abort-upgrade ]; then
  note "The other version was not installed. This version is ready again."
  exit 0
fi
note "installed. Run scuro doctor to check this host."
[ "$KEPT" -eq 0 ] || note "Kernels, images and VMs were kept. Run scuro upgrade to bring them up to date."
exit 0
