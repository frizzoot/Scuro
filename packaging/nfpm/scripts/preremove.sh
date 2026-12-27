#!/bin/sh
# Stop and disable Scuro on removal. Upgrades leave services and VMs alone.
# Settings, keys, images and vaults in /etc/scuro and /var/lib/scuro are kept.
set -eu
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
case "${1:-}" in
  remove|purge|0) ;;   # deb: remove/purge; rpm: 0 left after removal
  *) exit 0 ;;
esac
if [ -d /run/systemd/system ]; then
  . /usr/libexec/scuro/host-setup.sh
  check_gpu_idle /etc/systemd/system
fi
if [ -x /usr/libexec/scuro/package-preinstall ]; then
  /usr/libexec/scuro/package-preinstall
fi
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl disable --now scuro-firewall-refresh.path scuro scuro-helper scuro-firewall
fi
if [ -d /run/scuro-upgrade-package ]; then rmdir /run/scuro-upgrade-package; fi
rm -f /var/lib/scuro/install-unfinished
exit 0
