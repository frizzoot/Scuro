#!/bin/sh
# Hand the only GPU between the host and Scuro guests.
#
#   sudo sh packaging/gpu-host.sh status [CARD]
#   sudo sh packaging/gpu-host.sh release [CARD]   # host lets go of the GPU
#   sudo sh packaging/gpu-host.sh reclaim [CARD]   # host takes it back (no GPU VM running)
#   sudo sh packaging/gpu-host.sh take [CARD]      # stop the desktop, then release
#   sudo sh packaging/gpu-host.sh give [CARD]      # reclaim, then bring the desktop back
#   sudo sh packaging/gpu-host.sh revert [CARD]    # what the safety timer runs (see below)
#   sudo sh packaging/gpu-host.sh reserve [CARD]   # move one card to vfio-pci, nothing else (run at boot)
#
# CARD is a PCI address like 0000:01:00.0. Without it, SCURO_GPU is used, or the
# only supported card if the host has just one.
#
# take and give are what scuro-gpu@CARD.service runs, as `scuro gpu take` and `give`.
#
# On a host with one card, the local console goes dark while the card is released.
# SSH is unaffected.
#
# Display safety: when a monitor is connected to the card, take starts a timer
# (scuro-gpu-revert) that gives the card back after CONFIRM_SECS unless
# `scuro gpu keep` stops it. Someone who took their only display away can
# therefore always get it back by waiting. Keep CONFIRM_SECS equal to
# gpuConfirmSeconds in internal/cli/gpuhandoff.go.
set -eu

CONFIRM_SECS=60
SELF=/usr/local/libexec/scuro/gpu-host.sh

# VMs can use only NVIDIA cards of the Turing generation or newer, which have PCI
# device IDs from 0x1e00 on. Keep this equal to Supported in internal/gpu/gpu.go.
supported() {
  case "$(cat "$1/class" 2>/dev/null)" in 0x03*) ;; *) return 1 ;; esac
  [ "$(cat "$1/vendor" 2>/dev/null)" = 0x10de ] || return 1
  [ $(($(cat "$1/device" 2>/dev/null || echo 0))) -ge $((0x1e00)) ]
}
NEEDS="Scuro VMs can use only NVIDIA GPUs of the Turing generation (GTX 16, RTX 20) or newer"

# The card is named by whoever started the service, which an unprivileged user
# can do, so it must be a plain PCI address of a graphics card and nothing else.
GPU=${2:-${SCURO_GPU:-}}
if [ -z "$GPU" ]; then
  n=0
  for c in /sys/bus/pci/devices/*; do
    if supported "$c"; then GPU=$(basename "$c"); n=$((n + 1)); fi
  done
  if [ "$n" -eq 0 ]; then
    echo "this host has no supported GPU. $NEEDS" >&2
    exit 1
  elif [ "$n" -ne 1 ]; then
    echo "name the card: this host has $n supported GPUs (see scuro gpu ls)" >&2
    exit 1
  fi
fi
case "$GPU" in
  [0-9a-f][0-9a-f][0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f].[0-7]) ;;
  *) echo "not a PCI address: $GPU" >&2; exit 1 ;;
esac
DEV=/sys/bus/pci/devices/$GPU
case "$(cat "$DEV/class" 2>/dev/null)" in
  0x03*) ;;
  *) echo "$GPU is not a graphics card" >&2; exit 1 ;;
esac
# Before anything stops the desktop: the steps below know only the NVIDIA driver,
# so another card would not come back.
if [ "${1:-status}" != status ] && ! supported "$DEV"; then
  echo "$GPU is not supported. $NEEDS" >&2
  exit 1
fi
NV_MODULES="nvidia_drm nvidia_modeset nvidia_uvm nvidia"

driver() { basename "$(readlink "$1/driver" 2>/dev/null)" 2>/dev/null || true; }

status() {
  echo "GPU $GPU driver: $(driver "$DEV")"
  for f in "$DEV" "${DEV%.0}.1"; do
    [ -e "$f" ] && echo "  $(basename "$f"): $(driver "$f")"
  done
  echo "nvidia modules loaded: $(lsmod | awk '$1 ~ /^nvidia/ {printf "%s ", $1}')"
  echo "nvidia-persistenced: $(systemctl is-active nvidia-persistenced 2>/dev/null || true)"
  echo "display-manager: $(systemctl is-active display-manager 2>/dev/null || true)"
}

# Prints the outputs of the card that have a monitor attached, one per line.
connected() {
  for st in "$DEV"/drm/card*/card*-*/status; do
    [ -e "$st" ] || continue
    [ "$(cat "$st" 2>/dev/null)" = connected ] && basename "$(dirname "$st")"
  done
  return 0
}

need_root() { [ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }; }

# Cards handed over one at a time are marked here, one root-owned file each. The
# helper reads the marks: such a card stays on vfio-pci when its VM ends instead
# of going back to the host driver. Keep the path equal to the helper's
# -gpu-handed default.
HANDED=/run/scuro-gpu-taken
MARK=$HANDED/$(echo "$GPU" | tr : _)

# Prints another graphics card that uses the same host driver as this one.
shares_driver() {
  d=$(driver "$DEV")
  [ -n "$d" ] || return 0
  for c in /sys/bus/pci/devices/*; do
    [ "$c" = "$DEV" ] && continue
    case "$(cat "$c/class" 2>/dev/null)" in 0x03*) ;; *) continue ;; esac
    if [ "$(driver "$c")" = "$d" ]; then basename "$c"; return 0; fi
  done
  return 0
}

# Prints the processes that have this card's device files open.
open_users() {
  paths=""
  for n in "$DEV"/drm/*; do
    [ -e "$n" ] && case "$(basename "$n")" in card*|renderD*) paths="$paths /dev/dri/$(basename "$n")" ;; esac
  done
  minor=$(sed -n 's/^Device Minor:[[:space:]]*//p' "/proc/driver/nvidia/gpus/$GPU/information" 2>/dev/null)
  [ -n "$minor" ] && paths="$paths /dev/nvidia$minor"
  [ -n "$paths" ] || return 0
  for fd in /proc/[0-9]*/fd/*; do
    l=$(readlink "$fd" 2>/dev/null) || continue
    for p in $paths; do
      [ "$l" = "$p" ] && { pid=${fd#/proc/}; echo "${pid%%/*}: $(cat "/proc/${pid%%/*}/comm" 2>/dev/null) has $p open"; }
    done
  done
  return 0
}

# True while a VM has this card. The helper gives the device node of the card's
# IOMMU group to the VM's user for as long as the VM lasts, and only that user and
# root can open it, so no other program can pretend to be a VM.
vm_has_card() {
  group=$(readlink "$DEV/iommu_group" 2>/dev/null) || return 1
  node=/dev/vfio/${group##*/}
  owner=$(stat -c %u "$node" 2>/dev/null) || return 1 # no node, so no VM
  [ "$owner" = 0 ] || return 0
  # Any user can hold the node with O_PATH, which opens nothing, or a file of the
  # same name in a mount namespace of their own. Neither is this node, open.
  # shellcheck disable=SC2044 # these paths have no spaces
  for fd in $(find /proc/[0-9]*/fd -lname "$node" 2>/dev/null); do
    [ "$fd" -ef "$node" ] || continue
    flags=$(sed -n 's/^flags:[[:space:]]*//p' "${fd%/fd/*}/fdinfo/${fd##*/}" 2>/dev/null)
    [ -n "$flags" ] || continue # closed again
    [ $((flags & 010000000)) -ne 0 ] || return 0
  done
  return 1
}

# Moves this one card to vfio-pci and leaves every other card on its driver.
release_card() {
  users=$(open_users)
  if [ -n "$users" ]; then
    echo "processes are using this card:" >&2; echo "$users" >&2; exit 1
  fi
  if [ -n "$(driver "$DEV")" ]; then
    systemctl stop nvidia-persistenced 2>/dev/null || true
    # Detach the text console from the GPU framebuffer so the driver lets go.
    for vt in /sys/class/vtconsole/vtcon*; do
      if grep -q "frame buffer" "$vt/name" 2>/dev/null; then echo 0 > "$vt/bind" || true; fi
    done
    users=$(open_users)
    if [ -n "$users" ]; then
      echo "processes are using this card:" >&2; echo "$users" >&2; exit 1
    fi
  fi
  modprobe vfio-pci
  echo vfio-pci > "$DEV/driver_override"
  if [ -n "$(driver "$DEV")" ]; then
    # Unbinding can block if something still holds the card, so bound the wait.
    if ! timeout 30 sh -c 'echo "$1" > "/sys/bus/pci/drivers/$2/unbind"' sh "$GPU" "$(driver "$DEV")"; then
      printf '\n' > "$DEV/driver_override" || true
      echo "could not unbind $GPU from $(driver "$DEV")" >&2; exit 1
    fi
  fi
  echo "$GPU" > /sys/bus/pci/drivers_probe
  if [ "$(driver "$DEV")" != vfio-pci ]; then
    printf '\n' > "$DEV/driver_override" || true
    echo "$GPU did not bind to vfio-pci" >&2; exit 1
  fi
  mkdir -p "$HANDED" && chmod 0755 "$HANDED" && : > "$MARK" && chmod 0600 "$MARK"
  systemctl start nvidia-persistenced 2>/dev/null || true
  echo "released $GPU to vfio-pci; other cards are unchanged"
}

# Gives this one card back to its host driver.
reclaim_card() {
  if vm_has_card; then
    echo "a VM still has $GPU; stop it first (scuro stop NAME)" >&2
    exit 1
  fi
  rm -f "$MARK"
  printf '\n' > "$DEV/driver_override"
  if [ "$(driver "$DEV")" = vfio-pci ]; then
    echo "$GPU" > /sys/bus/pci/drivers/vfio-pci/unbind
  fi
  echo "$GPU" > /sys/bus/pci/drivers_probe 2>/dev/null || true
  for vt in /sys/class/vtconsole/vtcon*; do
    if grep -q "frame buffer" "$vt/name" 2>/dev/null; then echo 1 > "$vt/bind" || true; fi
  done
  status
}

release() {
  need_root
  [ -e "$DEV" ] || { echo "no PCI device $GPU" >&2; exit 1; }
  if [ "$(driver "$DEV")" = vfio-pci ]; then echo "already on vfio-pci"; return; fi

  # With a second card on the same driver, unloading the driver would take the
  # other card's desktop too, so move only this card.
  if [ "${CARD_MODE:-}" = 1 ] || [ -n "$(shares_driver)" ]; then
    release_card
    return
  fi

  if systemctl is-active --quiet display-manager 2>/dev/null; then
    echo "a desktop session is running; stop it first: systemctl stop display-manager" >&2
    exit 1
  fi
  if command -v nvidia-smi >/dev/null 2>&1; then
    # nvidia-smi prints its errors here too. It fails after an update of the driver
    # packages, until the host loads the new driver. Then only the unload below tells.
    if users=$(nvidia-smi --query-compute-apps=pid,process_name --format=csv,noheader 2>/dev/null) && [ -n "$users" ]; then
      echo "processes are using the GPU:" >&2; echo "$users" >&2; exit 1
    fi
  fi

  systemctl stop nvidia-persistenced 2>/dev/null || true
  # Detach the text console from the GPU framebuffer so nvidia_drm can unload.
  for vt in /sys/class/vtconsole/vtcon*; do
    if grep -q "frame buffer" "$vt/name" 2>/dev/null; then echo 0 > "$vt/bind" || true; fi
  done
  for m in $NV_MODULES; do
    if lsmod | grep -q "^$m "; then
      # Services stopped just above can hold the device for a moment.
      tries=0
      until modprobe -r "$m" 2>/dev/null; do
        tries=$((tries + 1))
        if [ "$tries" -ge 10 ]; then
          echo "could not unload $m; see: sudo fuser -v /dev/nvidia*" >&2; exit 1
        fi
        sleep 1
      done
    fi
  done
  modprobe vfio-pci
  echo "released: $(driver "$DEV" || true) (empty means free; the helper binds vfio-pci at VM start)"
}

reclaim() {
  need_root
  if [ -e "$MARK" ]; then
    reclaim_card
    return
  fi
  if [ "$(driver "$DEV")" = vfio-pci ]; then
    echo "the GPU is still on vfio-pci; stop the GPU VM first (scuro stop NAME)" >&2
    exit 1
  fi
  modprobe nvidia
  modprobe nvidia_uvm
  modprobe nvidia_modeset
  modprobe nvidia_drm || true
  echo "$GPU" > /sys/bus/pci/drivers_probe 2>/dev/null || true
  systemctl start nvidia-persistenced 2>/dev/null || true
  for vt in /sys/class/vtconsole/vtcon*; do
    if grep -q "frame buffer" "$vt/name" 2>/dev/null; then echo 1 > "$vt/bind" || true; fi
  done
  status
}

# Set for the card whose take stopped the desktop. Giving back a different
# card, or rolling back a failed take of it, leaves this card's desktop alone.
DESKTOP_STOPPED="/run/scuro-gpu-desktop-stopped-$GPU"

restore_desktop() {
  if [ -e "$DESKTOP_STOPPED" ]; then
    systemctl start display-manager && rm -f "$DESKTOP_STOPPED"
  fi
}

# Marks the card for VMs from boot (scuro gpu reserve): no desktop is stopped and
# no safety timer starts, because nothing is on screen yet. A person who reserves
# the only card of a host gives up that host's local display until they unreserve.
reserve() {
  need_root
  CARD_MODE=1
  release
}

take() {
  need_root
  # This unloads the host driver, and give has to load it again. An update of the
  # packages can leave the running kernel without one.
  if [ -z "$(shares_driver)" ] && lsmod | grep -q "^nvidia " && ! modinfo nvidia >/dev/null 2>&1; then
    echo "the NVIDIA driver of the running kernel is not installed any more, so the host could not use $GPU again. Reboot the host first" >&2
    exit 1
  fi
  had_display=$(connected)
  # With a second card, the desktop may be running on that one: stop it only if
  # this card has a monitor on it.
  if [ -n "$had_display" ] || [ -z "$(shares_driver)" ]; then
    if systemctl is-active --quiet display-manager 2>/dev/null; then
      touch "$DESKTOP_STOPPED"
      systemctl stop display-manager
    fi
  fi
  # A subshell, because release exits on refusal and the desktop must come back.
  if ! (release); then
    (reclaim) >/dev/null 2>&1 || true
    restore_desktop || true
    echo "could not take the GPU; the host still has it" >&2
    exit 1
  fi
  if [ -n "$had_display" ]; then
    # Without the timer a person could be left with no display and no way back,
    # so if it cannot be set, undo the take. Stop it with this card's service.
    # There is one timer, so a card whose timer still runs must be kept or
    # returned first. A run that failed must not stand in the way of the next.
    if ! systemd-run --quiet --collect --unit=scuro-gpu-revert --on-active="$CONFIRM_SECS" \
         --timer-property=AccuracySec=1s --timer-property="PartOf=scuro-gpu@$GPU.service" \
         "$SELF" revert "$GPU"; then
      (reclaim) >/dev/null 2>&1 || true
      restore_desktop || true
      echo "could not start the safety timer, so the GPU was not taken. If another card was taken just now, run scuro gpu keep first" >&2
      exit 1
    fi
  fi
}

# Run by the safety timer: give the card back unless a VM is already using it.
revert() {
  need_root
  if vm_has_card; then
    echo "a VM is using the GPU; not giving it back"
    return
  fi
  systemctl stop "scuro-gpu@$GPU.service"
}

give() {
  need_root
  # The reserve unit stops at shutdown too; the card is not handed back then.
  [ "$(systemctl is-system-running 2>/dev/null)" = stopping ] && return 0
  reclaim
  restore_desktop
}

case "${1:-status}" in
  status) status ;;
  release) release; status ;;
  reclaim) reclaim ;;
  take) take; status ;;
  give) give ;;
  revert) revert ;;
  reserve) reserve ;;
  *) echo "usage: $0 status|release|reclaim|take|give|revert|reserve" >&2; exit 2 ;;
esac
