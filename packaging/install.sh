#!/bin/sh
# Install or update Scuro on this host. Safe to re-run after every change.
#
#   sh packaging/install.sh             build Scuro, the CPU guest kernel (unless one is
#                                       selected or SCURO_CPU_KERNEL_BUNDLE names one) and
#                                       the debian image, then install, start and verify
#   sh packaging/install.sh --prebuilt  install the packaged CPU kernel and debian image
#   sh packaging/install.sh --check     check the host without installing
#   sh packaging/install.sh --prebuilt --check  also verify the packaged release
#   sh packaging/install.sh --force     restart services even if VMs are running
#
# Run it as your normal user; it asks for sudo and uses it for the
# system changes. A first install lets the user that runs it use Scuro. Root
# changes the list with sudo scuro user add|rm NAME. An update keeps the list.
set -eu
# Many hosts let the user's group write to new files. Scuro refuses keys and
# programs that anyone but their owner can change.
umask 022

# Debian's normal-user SSH PATH can omit packaged tools such as veritysetup.
export PATH="${PATH:-/usr/bin:/bin}:/usr/local/sbin:/usr/sbin:/sbin"

ROOT=$(cd "$(dirname "$0")/.." && pwd)
MODE=install
FORCE=0
PREBUILT=0
for a in "$@"; do
  case "$a" in
    --check) MODE=check ;;
    --prebuilt) PREBUILT=1 ;;
    --force) FORCE=1 ;;
    -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown option: $a (try --help)" >&2; exit 2 ;;
  esac
done

# Host setup shared with the package hooks: trusted_tool, setup_* and the VM
# uid range. Privileged steps run through sudo.
SU=sudo
. "$ROOT/packaging/host-setup.sh"
VM_UID_BASE=$SCURO_VM_UID_BASE
VM_UID_LAST=$SCURO_VM_UID_LAST

ETC=/etc/scuro
SOURCE_GATE=/run/scuro-upgrade-source
UNFINISHED=/var/lib/scuro/install-unfinished
UPGRADE_GUARDED=0
UPGRADE_STARTED=0
DOWNLOAD_PID=
# Keep bundle paths relative to where the installer was invoked.
for kind in CPU GPU; do
  case "$kind" in
    CPU) bundle=${SCURO_CPU_KERNEL_BUNDLE:-} ;;
    GPU) bundle=${SCURO_GPU_KERNEL_BUNDLE:-} ;;
  esac
  case "$bundle" in ''|/*) ;; *) bundle="$PWD/$bundle" ;; esac
  case "$kind" in
    CPU) SCURO_CPU_KERNEL_BUNDLE=$bundle ;;
    GPU) SCURO_GPU_KERNEL_BUNDLE=$bundle ;;
  esac
done
LOG="$ROOT/build/install.log"

# ---------------------------------------------------------------- output
# shellcheck source=ui.sh
. "$ROOT/packaging/ui.sh"
FAILED_SHOWN=0
STAGE="Starting the installer"
TMP=""
TOTAL_STEPS=7
[ "$MODE" = check ] && TOTAL_STEPS=1

retry_hint() {
  flags=""
  [ "$PREBUILT" -eq 0 ] || flags="$flags --prebuilt"
  [ "$MODE" != check ] || flags="$flags --check"
  [ "$FORCE" -eq 0 ] || flags="$flags --force"
  printf '   After fixing the problem, re-run from the same directory with the same settings.\n' >&2
  printf '   sh "%s/packaging/install.sh"%s\n' "$ROOT" "$flags" >&2
}
die() {
  FAILED_SHOWN=1
  printf '\n%s%s %s%s\n' "$C_BAD" "$T_BAD" "$*" "$C_OFF" >&2
  retry_hint
  exit 1
}
finish() {
  code=$1
  if [ "$code" -ne 0 ] && [ "$FAILED_SHOWN" -eq 0 ]; then
    printf '\n%s%s %s stopped (exit %s). See the command output above.%s\n' "$C_BAD" "$T_BAD" "$STAGE" "$code" "$C_OFF" >&2
    retry_hint
  fi
  if [ "$UPGRADE_GUARDED" -eq 1 ]; then
    if [ "$code" -eq 0 ] || [ "$UPGRADE_STARTED" -eq 0 ]; then
      sudo rmdir "$SOURCE_GATE"
      [ "$code" -ne 0 ] || sudo rm -f "$UNFINISHED"
    else
      printf '   VM starts are blocked while the install is incomplete. Retry the same installer.\n' >&2
    fi
  fi
  if [ -n "$TMP" ]; then rm -rf -- "$TMP"; fi
  if [ -n "$DOWNLOAD_PID" ]; then kill "$DOWNLOAD_PID" 2>/dev/null || true; fi
}
trap 'finish "$?"' EXIT
have() { command -v "$1" >/dev/null 2>&1; }
isnum() { case "$1" in ''|*[!0-9]*) return 1;; esac; }

# tcp_reach UID HOST PORT: can this uid open a TCP connection? Uses bash's
# /dev/tcp so no extra tools are needed.
tcp_reach() {
  sudo -n setpriv --reuid="$1" --regid="$1" --clear-groups \
    timeout 5 bash -c 'if : <>"/dev/tcp/$1/$2"; then exit 0; else exit 3; fi' probe "$2" "$3" >/dev/null 2>&1
}

printf '%sScuro %s%s  %s%s on %s, %s%s\n' "$C_HEAD" "$MODE" "$C_OFF" "$C_DIM" "$(id -un)" "$(uname -n)" "$(date '+%Y-%m-%d %H:%M')" "$C_OFF"

# ---------------------------------------------------------------- 1. checks
step "Host checks"

if [ "$(id -u)" -ne 0 ]; then ok "Running as $(id -un)"; else bad "Run this as a normal user, not root (it calls sudo itself)"; fi
if [ -e /usr/lib/systemd/system/scuro.service ] || [ -e /usr/bin/scuro ]; then
  bad "Scuro is installed through a package manager. Update it with that package manager, or see docs/getting-started.md to switch installers"
fi

# Which package manager names the packages in the hints below. Scuro only prints
# these; it never installs packages for you.
if have apt-get; then PM=apt; elif have dnf; then PM=dnf; elif have pacman; then PM=pacman; else PM=""; fi
pkg() { # pkg KEY: the package that provides KEY on this distro
  case "$PM:$1" in
    apt:qemu-system-aarch64) echo qemu-system-arm ;;
    dnf:qemu-system-aarch64) echo qemu-system-aarch64-core ;;
    apt:qemu-system-x86_64|pacman:qemu-system-x86_64) echo qemu-system-x86 ;;
    dnf:qemu-system-x86_64) echo qemu-system-x86-core ;;
    *:nft) echo nftables ;;
    *:setpriv) echo util-linux ;;
    *:modprobe|*:modinfo) echo kmod ;;
    apt:ip) echo iproute2 ;;
    dnf:ip) echo iproute ;;
    pacman:ip) echo iproute2 ;;
    apt:ssh) echo openssh-client ;;
    dnf:ssh) echo openssh-clients ;;
    pacman:ssh) echo openssh ;;
    apt:go) echo golang-go ;;
    dnf:go) echo golang ;;
    pacman:go) echo go ;;
    *:erofs) echo erofs-utils ;;
    apt:debootstrap|dnf:debootstrap|pacman:debootstrap) echo debootstrap ;;
    apt:keyring|pacman:keyring) echo debian-archive-keyring ;;
    dnf:keyring) echo debian-keyring ;;
    *:mkfs.erofs) echo erofs-utils ;;
    apt:veritysetup) echo cryptsetup-bin ;;
    pacman:veritysetup) echo cryptsetup ;;
    apt:xz) echo xz-utils ;;
    apt:gpg) echo gnupg ;;
    dnf:gpg) echo gnupg2 ;;
    pacman:gpg) echo gnupg ;;
    apt:openssl) echo libssl-dev ;;
    dnf:openssl) echo openssl-devel ;;
    pacman:openssl) echo openssl ;;
    apt:libelf) echo libelf-dev ;;
    dnf:libelf) echo elfutils-libelf-devel ;;
    pacman:libelf) echo libelf ;;
    *) echo "$1" ;;
  esac
}

HOST_TOOLS="systemctl journalctl sudo setpriv flock modprobe modinfo ip bash timeout tar swtpm ssh"
if [ "$PREBUILT" -eq 1 ]; then
  HOST_TOOLS="$HOST_TOOLS veritysetup"
else
  HOST_TOOLS="make go $HOST_TOOLS"
fi
MISSING=""
for c in $HOST_TOOLS; do
  have "$c" || [ -x "/usr/sbin/$c" ] || MISSING="$MISSING $c"
done
if [ -z "$MISSING" ]; then
  ok "Tools: $HOST_TOOLS"
else
  HINT=""
  for c in $MISSING; do
    HINT="$HINT $(pkg "$c")"
  done
  bad "Missing tools:$MISSING"
  PACKAGES=$(printf '%s\n' "$HINT" | tr ' ' '\n' | awk 'NF && !seen[$0]++ {printf "%s%s", sep, $0; sep=" "}')
  case "$PM" in
    apt|dnf) info "Install them with sudo $PM install $PACKAGES" ;;
    pacman) info "Install them with sudo pacman -S $PACKAGES" ;;
  esac
fi
if have systemctl; then
  if systemctl show --property=Version --value >/dev/null 2>&1; then
    ok "systemd is running"
  else
    bad "Cannot reach systemd. Run on a booted Linux host, or in WSL2 add systemd=true under [boot] in /etc/wsl.conf and run wsl --shutdown"
  fi
fi
if [ "$PREBUILT" -eq 0 ] && have go; then
  # The Makefile pins the toolchain, and Go 1.21 or newer fetches it by itself.
  PINNED_GO=$(sed -n 's/^GOTOOLCHAIN[[:space:]]*?*=[[:space:]]*//p' Makefile 2>/dev/null | head -n 1)
  GO_VERSION=$(GOTOOLCHAIN=local go env GOVERSION 2>/dev/null || true)
  go_at_least() { [ -n "$GO_VERSION" ] && [ "$(printf '%s\n' "$1" "$GO_VERSION" | sort -V | head -n 1)" = "$1" ]; }
  if go_at_least go1.21; then
    ok "Go toolchain $GO_VERSION"
    if [ -n "$PINNED_GO" ] && ! go_at_least "$PINNED_GO"; then
      info "The build uses $PINNED_GO. If needed, Go downloads it and checks it against Go's checksum database"
    fi
  else
    bad "Building Scuro needs Go 1.21 or newer, which fetches the pinned toolchain. Install Go from the distribution or go.dev, or use the prebuilt release"
  fi
fi
QEMU_PROGRAM=$(qemu_program)
ARM=""
# The same oldest versions as in internal/vm.
QEMU_OLDEST=5.0
if [ "$QEMU_PROGRAM" = qemu-system-aarch64 ]; then ARM=1; QEMU_OLDEST=7.1; fi
QEMU_PATH=$(trusted_tool "$QEMU_PROGRAM") || QEMU_PATH=""
NFT_PATH=$(trusted_tool nft) || NFT_PATH=""
if [ -n "$QEMU_PATH" ]; then
  ok "qemu: $QEMU_PATH"
  QV=$("$QEMU_PATH" --version 2>/dev/null | sed -n '1s/[^0-9]*\([0-9][0-9]*\.[0-9][0-9]*\).*/\1/p')
  if [ -n "$QV" ] && [ "$(printf '%s\n' "$QEMU_OLDEST" "$QV" | sort -V | head -n 1)" != "$QEMU_OLDEST" ]; then
    OLD="QEMU $QV is too old for the options that Scuro uses. Install QEMU $QEMU_OLDEST or newer"
    if [ -n "$ARM" ]; then bad "$OLD"; else warn "$OLD"; fi
  fi
else
  bad "$QEMU_PROGRAM is not installed, or is not in a root-owned system directory${PM:+ (package: $(pkg "$QEMU_PROGRAM"))}"
fi
if [ -n "$NFT_PATH" ]; then ok "nft: $NFT_PATH"; else bad "nft is not installed, or is not in a root-owned system directory${PM:+ (package: $(pkg nft))}"; fi
# A source install builds the debian image, and the CPU guest kernel when none
# is selected yet and no signed bundle was given. Check their tools up front.
NEED_DEBIAN_BUILD=0
NEED_KERNEL_BUILD=0
# An unsearchable parent makes an unprivileged existence test inconclusive.
# Defer only that check until the installer has its normal sudo credential.
can_inspect_parent() {
  parent=${1%/*}
  while [ "$parent" != "" ]; do
    if [ -d "$parent" ]; then [ -x "$parent" ]; return; fi
    parent=${parent%/*}
  done
  return 0
}
HAD_SCURO=0
if have scuro; then HAD_SCURO=1; fi
debian_path=/var/lib/scuro/images/debian
cpu_selection=/var/lib/scuro/kernels/cpu/current.json
defer_debian=0
defer_cpu=0
if [ "$PREBUILT" -eq 0 ]; then
  if ! can_inspect_parent "$debian_path"; then defer_debian=1
  elif [ ! -e "$debian_path" ] && [ ! -L "$debian_path" ]; then NEED_DEBIAN_BUILD=1; fi
  if [ -z "$SCURO_CPU_KERNEL_BUNDLE" ]; then
    if ! can_inspect_parent "$cpu_selection"; then defer_cpu=1
    elif [ ! -e "$cpu_selection" ]; then NEED_KERNEL_BUILD=1; fi
  fi
fi
if [ "$defer_debian" -eq 1 ] || [ "$defer_cpu" -eq 1 ]; then
  info "Existing image or kernel state is private. The installer will check its build dependencies after sudo authentication"
fi
need_tools() { # need_tools WHAT TOOL...: one line naming what is missing and its packages
  what=$1; shift
  MISSING=""
  for c in "$@"; do
    case "$c" in
      keyring) [ -r /usr/share/keyrings/debian-archive-keyring.gpg ] || MISSING="$MISSING $c" ;;
      libelf) [ -e /usr/include/libelf.h ] || { have pkg-config && pkg-config --exists libelf; } || MISSING="$MISSING $c" ;;
      openssl) [ -e /usr/include/openssl/ssl.h ] || MISSING="$MISSING $c" ;;
      *) have "$c" || [ -x "/usr/sbin/$c" ] || MISSING="$MISSING $c" ;;
    esac
  done
  if [ -z "$MISSING" ]; then
    ok "$what tools"
    return
  fi
  HINT=""
  for c in $MISSING; do HINT="$HINT $(pkg "$c")"; done
  PACKAGES=$(printf '%s\n' "$HINT" | tr ' ' '\n' | awk 'NF && !seen[$0]++ {printf "%s%s", sep, $0; sep=" "}')
  bad "Missing $what tools:$MISSING"
  case "$PM" in
    apt|dnf) info "Install them with sudo $PM install $PACKAGES" ;;
    pacman) info "Install them with sudo pacman -S $PACKAGES" ;;
  esac
}
debian_build_tools() {
  need_tools "Debian image" debootstrap keyring mkfs.erofs veritysetup
}
kernel_build_tools() {
  need_tools "guest kernel" curl xz gcc flex bison bc zstd gpg perl libelf openssl
  info "No CPU guest kernel is selected yet, so this install builds one from kernel.org source (about 2 to 10 minutes, plus the download)"
  info "To use a signed kernel bundle instead: SCURO_CPU_KERNEL_BUNDLE=FILE sh packaging/install.sh"
}
[ "$NEED_DEBIAN_BUILD" -eq 0 ] || debian_build_tools
[ "$NEED_KERNEL_BUILD" -eq 0 ] || kernel_build_tools

# After a kernel update some distros (Arch) remove the running kernel's modules until
# you reboot, so modprobe and nft fail with confusing errors. Say so up front.
WSL=""
case $(uname -r) in *[Mm]icrosoft*) WSL=1 ;; esac
WSL_UPDATE="update WSL from Windows (wsl --update, then wsl --shutdown), then run this again"
if [ ! -d "/lib/modules/$(uname -r)" ]; then
  if [ -n "$WSL" ]; then
    # Older WSL2 kernels have no modules and no vhost_vsock; newer ones ship it.
    [ -e /dev/vhost-vsock ] || bad "The WSL kernel $(uname -r) has no vhost_vsock. Scuro reaches guests only through vhost_vsock. $WSL_UPDATE"
  else
    bad "The modules for the running kernel ($(uname -r)) are missing, usually after a kernel update: reboot, then run this again"
  fi
fi
if [ -c /dev/kvm ]; then
  ok "/dev/kvm"
else
  if [ -n "$WSL" ]; then
    bad "/dev/kvm is missing. WSL2 needs Windows 11 for nested virtualization; check that nestedVirtualization is not false under [wsl2] in %UserProfile%\\.wslconfig, run wsl --shutdown, then run this again"
  elif [ -n "$ARM" ]; then
    bad "/dev/kvm is missing. Use a 64-bit kernel with KVM, or turn on nested virtualization if this host is a VM"
  else
    bad "/dev/kvm is missing. Enable Intel VT-x or AMD-V in firmware, or enable nested virtualization if this host is a VM"
  fi
fi
if [ -c /dev/vhost-vsock ]; then
  ok "/dev/vhost-vsock"
elif have modinfo && modinfo vhost_vsock >/dev/null 2>&1; then
  info "The installer will load vhost_vsock"
else
  bad "vhost_vsock is unavailable. Install the modules for the running kernel and reboot"
fi
KVM_GID=$(getent group kvm | cut -d: -f3 || true)
if isnum "${KVM_GID:-}"; then ok "kvm group (gid $KVM_GID)"; else bad "The kvm group is missing. Install or repair the distribution's QEMU package"; fi
if [ -f /sys/fs/cgroup/cgroup.controllers ]; then
  CONTROLLERS=$(missing_controllers)
  case " $CONTROLLERS " in
    "  ") ok "cgroup v2" ;;
    *" memory "*) bad "The kernel does not offer these cgroup controllers, which limit each VM: $CONTROLLERS. Add cgroup_enable=memory to the kernel command line and reboot the host. On a Raspberry Pi, it goes at the end of the only line of /boot/firmware/cmdline.txt" ;;
    *) bad "The kernel does not offer these cgroup controllers, which limit each VM: $CONTROLLERS. Use a kernel that has them" ;;
  esac
elif [ -n "$WSL" ]; then bad "cgroup v2 not mounted alone at /sys/fs/cgroup (this WSL kernel uses the mixed v1/v2 layout): $WSL_UPDATE"
else bad "cgroup v2 not mounted at /sys/fs/cgroup"; fi
if [ -n "$ARM" ]; then info "On an ARM computer, VMs cannot have a GPU or start from an imported disk"
elif [ -n "$(ls -A /sys/kernel/iommu_groups 2>/dev/null)" ]; then ok "IOMMU active"
elif [ -n "$WSL" ]; then warn "This WSL2 host has no IOMMU. Only CPU VMs can run"; fi

# The cards that a VM can use, by the same rule as gpu-host.sh: is each one alone
# in its IOMMU group (bridges and its own audio function aside), so it can go to a
# VM? Reads sysfs only; changes nothing.
VMGPU=""
for D in /sys/bus/pci/devices/*; do
  [ -z "$ARM" ] || break
  [ -r "$D/vendor" ] && [ "$(cat "$D/vendor")" = 0x10de ] || continue
  case "$(cat "$D/class" 2>/dev/null)" in 0x03*) ;; *) continue ;; esac
  [ $(($(cat "$D/device"))) -ge $((0x1e00)) ] || continue
  VMGPU=1
  A=${D##*/}
  DRV=$(basename "$(readlink "$D/driver" 2>/dev/null)" 2>/dev/null || true)
  GRP=$(basename "$(readlink "$D/iommu_group" 2>/dev/null)" 2>/dev/null || true)
  if ! isnum "${GRP:-x}"; then
    warn "NVIDIA card $A has no IOMMU group; GPU passthrough is unavailable for it"
    continue
  fi
  SHARED=""
  for M in /sys/kernel/iommu_groups/"$GRP"/devices/*; do
    MA=${M##*/}
    [ "${MA%.*}" = "${A%.*}" ] && continue
    case "$(cat "$M/class" 2>/dev/null)" in 0x0604*) continue ;; esac
    SHARED="$SHARED $MA"
  done
  if [ -z "$SHARED" ]; then
    ok "NVIDIA card $A: IOMMU group $GRP is clean (driver ${DRV:-none})"
  else
    warn "NVIDIA card $A shares IOMMU group $GRP with$SHARED; a VM would need all of them, so use another slot or see: scuro gpu preflight"
  fi
done
if [ -z "$VMGPU" ] && [ -z "$WSL" ] && [ -z "$ARM" ]; then
  info "No supported GPU, so only CPU VMs can run. GPU VMs need an NVIDIA GPU of the Turing generation (GTX 16, RTX 20) or newer"
fi

RESOLVERS=$(awk '$1 == "nameserver" {printf "%s%s", sep, $2; sep=" "}' /etc/resolv.conf 2>/dev/null || true)
if [ -n "$RESOLVERS" ]; then ok "DNS resolvers: $RESOLVERS"; else bad "No nameserver in /etc/resolv.conf (the router needs DNS)"; fi
if have ufw && sudo -n ufw status 2>/dev/null | grep -q '^Status: active'; then
  info "Ufw is active; that's fine, Scuro uses its own nftables table"
fi

IMAGES=""
IMAGE_STORE=/var/lib/scuro/images
for m in /var/lib/scuro/images/*/manifest.json; do
  [ -f "$m" ] && IMAGES="$IMAGES $(basename "$(dirname "$m")")"
done
if [ -n "$IMAGES" ]; then
  ok "Images:$IMAGES"
elif [ -d "$IMAGE_STORE" ] && { [ ! -r "$IMAGE_STORE" ] || [ ! -x "$IMAGE_STORE" ]; }; then
  info "The image store is private. Use scuro image ls once the service is running"
elif [ "$PREBUILT" -eq 1 ]; then
  info "The release includes the Debian image"
else
  info "This install builds the debian image"
fi
UNSIGNED=""
for i in $IMAGES; do
  [ -f "/var/lib/scuro/images/$i/manifest.sig" ] || UNSIGNED="$UNSIGNED $i"
done
[ -z "$UNSIGNED" ] || warn "Unsigned images (they will not start):$UNSIGNED; sign them after this install with: scuro image sign$UNSIGNED"

# Read systemd's effective argv, including ExecStart overrides, to keep the
# peers setting across a re-run.
daemon_args() {
  systemctl show scuro.service -p ExecStart --value 2>/dev/null |
    sed -n 's/.*argv\[\]=\([^;]*\);.*/\1/p'
}
peers_in_args() {
  awk '{ for (i=1; i<=NF; i++) {
    if ($i ~ /^--?peers(=(1|t|T|TRUE|true|True))?$/) peer=1
    if ($i ~ /^--?peers=(0|f|F|FALSE|false|False)$/) peer=0
  }} END { print peer + 0 }'
}
DAEMON_ARGS=$(daemon_args)
if [ -z "$DAEMON_ARGS" ] && [ "$(systemctl show scuro.service -p LoadState --value 2>/dev/null || true)" = loaded ]; then
  bad "Cannot read the existing Scuro service command. Inspect systemctl show scuro -p ExecStart before upgrading"
fi
EFFECTIVE_PEERS=$(printf '%s\n' "$DAEMON_ARGS" | peers_in_args)
PEERS=$EFFECTIVE_PEERS
case "${SCURO_PEERS:-}" in
  '') ;;
  0|1) PEERS=$SCURO_PEERS ;;
  *) bad "SCURO_PEERS must be 0 or 1" ;;
esac
if [ "$PEERS" -ne "$EFFECTIVE_PEERS" ]; then
  for dropin in $(systemctl show scuro.service -p DropInPaths --value 2>/dev/null); do
    if ! [ -r "$dropin" ] || grep -Eq '^[[:space:]]*ExecStart[[:space:]]*=' "$dropin"; then
      bad "$dropin overrides Scuro's start command. Set its -peers flag to match SCURO_PEERS and run sudo systemctl daemon-reload before retrying"
    fi
  done
fi
if [ "$PEERS" -eq 1 ]; then ok "Paired hosts: on"; fi

# The connection check settings are read here, with the other host checks,
# so a wrong value stops the run before anything on the host changes.
PROBES=${SCURO_PROBES:-on}
PROBE_HOST=${SCURO_PROBE_HOST:-deb.debian.org}
case "$PROBES" in
  on|none) ;;
  *) bad "SCURO_PROBES is on or none, not $PROBES" ;;
esac
case "$PROBE_HOST" in
  *[!A-Za-z0-9.-]*|"") bad "SCURO_PROBE_HOST must be a host name, not $PROBE_HOST" ;;
esac

if [ "$PREBUILT" -eq 0 ] && [ -n "$SCURO_CPU_KERNEL_BUNDLE" ]; then
  [ -f "$SCURO_CPU_KERNEL_BUNDLE" ] && [ -r "$SCURO_CPU_KERNEL_BUNDLE" ] ||
    bad "Cannot read the CPU bundle. Set SCURO_CPU_KERNEL_BUNDLE to the signed CPU archive"
fi
if [ -n "$SCURO_GPU_KERNEL_BUNDLE" ]; then
  [ -f "$SCURO_GPU_KERNEL_BUNDLE" ] && [ -r "$SCURO_GPU_KERNEL_BUNDLE" ] ||
    bad "Cannot read the GPU bundle. Check SCURO_GPU_KERNEL_BUNDLE or omit it for CPU-only use"
fi

if [ "$PREBUILT" -eq 1 ]; then
  # The machine field of an ELF file: 3e is x86-64, b7 is 64-bit ARM.
  case "$(uname -m):$(od -An -tx1 -j18 -N1 "$ROOT/bin/scuro-helper" 2>/dev/null | tr -d ' ')" in
    x86_64:3e|aarch64:b7) ;;
    *:3e) bad "This archive is for x86-64 hosts, and this host is $(uname -m)" ;;
    *:b7) bad "This archive is for 64-bit ARM hosts, and this host is $(uname -m)" ;;
    *) bad "The programs in bin are missing or damaged. Extract a fresh copy of the verified archive" ;;
  esac
  [ -x /usr/bin/swtpm ] || bad "The debian image requires /usr/bin/swtpm for its encrypted vault"
  [ -z "${SCURO_CPU_KERNEL_BUNDLE:-}" ] || bad "--prebuilt uses the CPU kernel in the archive"
  for b in scuro scuro-helper scuro-agent; do
    [ -x "$ROOT/bin/$b" ] || bad "Prebuilt release is missing bin/$b"
  done
  if [ "$N_BAD" -eq 0 ]; then
    # A fresh host trusts the release keys shipped with this archive (as the
    # packages do). An existing list of publishers is not changed.
    TMP=$(mktemp -d)
    set --
    build_keys=0
    for kind in kernel image; do
      keys="$ETC/$kind-keys"
      if [ ! -d "$keys" ]; then
        keys="$TMP/$kind"
        mkdir "$keys"
        cp "$ROOT/packaging/keys/$kind-publisher.pub" "$keys/scuro-release.pub"
        build_keys=1
      fi
      set -- "$@" "-$kind-keys" "$keys"
    done
    [ "$build_keys" -eq 0 ] || set -- -build "$@"
    "$ROOT/bin/scuro-helper" verify-release "$@" "$ROOT/release" ||
      bad "Release verification failed. Check the archive checksum and verify the CPU and Debian publisher keys (docs/release.md)"
    rm -rf -- "$TMP"
    TMP=""
    "$ROOT/bin/scuro" policy check "$ROOT/images/debian/policy.json" ||
      bad "The bundled Debian policy is invalid. Extract a fresh copy of the verified archive"
  fi
  SCURO_CPU_KERNEL_BUNDLE="$ROOT/release/cpu.tar"
fi
if [ "$N_BAD" -ne 0 ]; then
  die "$N_BAD host check(s) failed. Fix the problems above before installing"
fi
if [ "$MODE" = check ]; then
  printf '\n%sChecks passed%s (%d ok, %d warning(s)). Nothing was changed.\n' "$C_OK" "$C_OFF" "$N_OK" "$N_WARN"
  exit 0
fi

# Query running and paused VMs before replacing anything on an existing host.
# An unavailable inventory is not evidence that it is safe to restart.
check_running() {
  live=0
  for unit in scuro.service scuro-helper.service; do
    state=$(systemctl show "$unit" -p ActiveState --value) ||
      die "Cannot inspect $unit before installing"
    case "$state" in inactive|failed) ;; *) live=1 ;; esac
  done
  if [ "$live" -eq 0 ] && [ ! -S /run/scuro/daemon.sock ]; then return; fi
  if ! result=$(sudo bin/scuro upgrade-check 2>&1); then
    printf '%s\n' "$result" >&2
    [ "$FORCE" -eq 1 ] || die "Cannot confirm that the VMs are stopped and starts are blocked. Stop the VMs, then retry. --force restarts the services and stops any running VMs"
    warn "Restarting the services stops running VMs and their forwards (--force)"
  fi
}

printf '\nThis needs sudo for the system changes.\n'
sudo -v || die "Cannot get root access with sudo. Run sudo -v and fix any reported problem"

if [ "$defer_debian" -eq 1 ] && ! sudo test -e "$debian_path" && ! sudo test -L "$debian_path"; then
  NEED_DEBIAN_BUILD=1
  debian_build_tools
fi
if [ "$defer_cpu" -eq 1 ] && ! sudo test -e "$cpu_selection"; then
  NEED_KERNEL_BUILD=1
  kernel_build_tools
fi
[ "$N_BAD" -eq 0 ] || die "Install the missing build dependencies listed above, then retry"
TOTAL_STEPS=$((7 + NEED_KERNEL_BUILD + NEED_DEBIAN_BUILD))
# Existing data belongs to this installer before the long build starts. Otherwise a
# purge of a removed Scuro package could delete it in the meantime. The record of the
# installer also says if the first install was finished, so check the release keys first.
RELEASE_KEYS=0
if [ "$PREBUILT" -eq 1 ] ||
   { grep -qs '^scuro-image-pubkey-v2 ' "$ROOT/packaging/keys/kernel-publisher.pub" &&
     grep -qs '^scuro-image-pubkey-v2 ' "$ROOT/packaging/keys/image-publisher.pub"; }; then
  RELEASE_KEYS=1
fi
if [ -d "$ETC" ] || [ -d /var/lib/scuro ]; then
  [ "$RELEASE_KEYS" -eq 0 ] ||
    check_release_keys "$ROOT/packaging/keys/kernel-publisher.pub" "$ROOT/packaging/keys/image-publisher.pub" ||
    die "The Scuro release keys in $ETC are not ready"
  setup_owner source || die "Could not write $ETC/installer"
fi

# ---------------------------------------------------------------- 2. build
cd "$ROOT"
if [ "$PREBUILT" -eq 1 ]; then
  step "Use packaged programs"
  ok "scuro, scuro-helper and scuro-agent are included"
else
  step "Build"
  mkdir -p "$(dirname "$LOG")"
  if make build >"$LOG" 2>&1; then
    for b in bin/scuro bin/scuro-helper bin/scuro-agent; do
      ok "$b  $(sha256sum "$b" | cut -c1-12)"
    done
    info "Full build log: build/install.log"
  else
    tail -n 20 "$LOG" | sed 's/^/     /'
    die "Build failed (full log: build/install.log)"
  fi
fi

# A fresh host trusts Scuro's release keys for kernels and images, as the
# packages do. An existing publisher list, even an empty one, is kept as it is.
if [ "$RELEASE_KEYS" -eq 1 ]; then
  TRUSTED_KINDS=$(setup_release_keys packaging/keys/kernel-publisher.pub packaging/keys/image-publisher.pub) ||
    die "Could not trust the Scuro release keys in $ETC"
  for kind in $TRUSTED_KINDS; do
    ok "Trusted the Scuro release $kind key ($ETC/$kind-keys/scuro-release.pub)"
  done
fi

# No CPU kernel yet and no bundle given: build one here, signed with your own
# kernel key, and trust that key for this host.
if [ "$NEED_KERNEL_BUILD" -eq 1 ]; then
  step "Guest kernel"
  KLOG="$ROOT/build/kernel.log"
  if [ "$NEED_DEBIAN_BUILD" -eq 1 ]; then
    # The compiler does not need the network, so the Debian packages come in
    # meanwhile. The image build downloads whatever is missing after this.
    bin/scuro build -download-only -y debian >"$ROOT/build/download.log" 2>&1 &
    DOWNLOAD_PID=$!
  fi
  info "Building the CPU guest kernel from kernel.org source. This takes about 2 to 10 minutes, plus the download (log: build/kernel.log)"
  if bin/scuro kernel build cpu >"$KLOG" 2>&1; then
    BUNDLE="${SCURO_KERNEL_DIR:-$HOME/scuro-kernel}/scuro-kernel-cpu.tar"
    ok "CPU kernel built and signed: $BUNDLE"
  else
    tail -n 20 "$KLOG" | sed 's/^/     /'
    die "The CPU kernel build failed (full log: build/kernel.log)"
  fi
  sudo -v || die "Cannot get root access with sudo. Run sudo -v and fix any reported problem"
  KPUB=${XDG_CONFIG_HOME:-$HOME/.config}/scuro/kernel-signing.pub
  KTRUST="$ETC/kernel-keys/$(id -un).pub"
  if ! sudo cmp -s "$KPUB" "$KTRUST"; then
    sudo test ! -e "$KTRUST" || die "$KTRUST holds a different key. Remove it if it is no longer trusted, then retry"
    # A fresh host without the release keys has no kernel key directory yet.
    make_dir "$ETC" && make_dir "$ETC/kernel-keys" || die "Could not create $ETC/kernel-keys"
    write_file "$KTRUST" < "$KPUB" || die "Could not trust the kernel key"
  fi
  ok "Trusted the kernel key: $KTRUST"
  SCURO_CPU_KERNEL_BUNDLE=$BUNDLE
fi

# Signed guest kernels are a required release component. Validate everything
# before replacing binaries or changing service configuration. Publisher keys
# must already have been trusted deliberately; no image key is imported here.
step "Verify guest kernel releases"
if [ -z "${SCURO_CPU_KERNEL_BUNDLE:-}" ]; then
  bin/scuro kernel verify -installed cpu || die "The selected CPU kernel did not verify. Inspect it with scuro kernel ls -details, or give a signed bundle with SCURO_CPU_KERNEL_BUNDLE=FILE (docs/kernel.md)"
elif [ "$PREBUILT" -eq 0 ]; then
  bin/scuro kernel verify cpu "$SCURO_CPU_KERNEL_BUNDLE" || die "CPU kernel bundle did not verify. Check its checksum and trusted publisher (docs/kernel.md)"
fi
if [ -n "${SCURO_GPU_KERNEL_BUNDLE:-}" ]; then
  bin/scuro kernel verify gpu "$SCURO_GPU_KERNEL_BUNDLE" || die "GPU kernel bundle did not verify. Check its checksum and trusted publisher (docs/kernel.md)"
elif [ -e /var/lib/scuro/kernels/gpu/current.json ] || [ -L /var/lib/scuro/kernels/gpu/current.json ]; then
  # The helper checks the GPU kernel again at every GPU VM start, so a stale
  # selection blocks only GPU VMs, and gpu setup replaces it after the install.
  bin/scuro kernel verify -installed gpu ||
    warn "The selected GPU kernel does not verify, so GPU VMs cannot start. After the install, run scuro gpu setup to build and select a new one"
fi
# The shell holds the lock until its exit trap has dealt with the gate.
sudo sh -c 'umask 022; set -C; : > /run/scuro-upgrade-source.lock' 2>/dev/null ||
  [ -f /run/scuro-upgrade-source.lock ] || die "Could not create the upgrade lock"
exec 9</run/scuro-upgrade-source.lock
flock -n 9 || die "Another Scuro install or removal is running"
if [ -d "$SOURCE_GATE" ]; then UPGRADE_STARTED=1; fi
sudo mkdir -p -m 0755 "$SOURCE_GATE" || die "Could not block VM starts for the upgrade"
UPGRADE_GUARDED=1
[ ! -e /run/scuro-peer-setup ] || die "A peering change is in progress"
[ ! -e /run/scuro-upgrade-package ] || die "A package upgrade is in progress. Finish it before running the source installer"
if [ -e /usr/lib/systemd/system/scuro.service ] || [ -e /usr/bin/scuro ]; then
  die "Scuro is installed through a package manager. See docs/getting-started.md to switch installers"
fi
check_running
UPGRADE_STARTED=1
# A reboot clears /run. This mark is on the disk, so it is still there after a power failure.
sudo sh -c 'umask 022; mkdir -p /var/lib/scuro && : >"$1" && sync -f "$1"' mark "$UNFINISHED" ||
  die "Could not write $UNFINISHED. Check the disk"
setup_owner source || die "Could not write $ETC/installer"
# Initialize the allowlist before replacing any live binaries or units. A
# retry keeps an existing list, including any accounts deliberately removed.
# A host without the list (a first install, or one whose /etc/scuro was
# cleared) starts with the installing user.
setup_users bin/scuro "$(id -u)" || die "The CLI access list $ETC/users is not ready"
if [ ! -c /dev/vhost-vsock ]; then
  sudo modprobe vhost_vsock && [ -c /dev/vhost-vsock ] ||
    die "Could not open /dev/vhost-vsock after loading the module. Run sudo modprobe vhost_vsock for details"
fi
if [ -n "${SCURO_CPU_KERNEL_BUNDLE:-}${SCURO_GPU_KERNEL_BUNDLE:-}" ]; then
  [ -e /var/lib/scuro ] || sudo mkdir -m 0755 /var/lib/scuro
fi
if [ -n "${SCURO_CPU_KERNEL_BUNDLE:-}" ]; then
  # The invoking user opens the bundle before it passes to the privileged command.
  # shellcheck disable=SC2024
  sudo bin/scuro kernel install cpu < "$SCURO_CPU_KERNEL_BUNDLE" || die "CPU kernel selection failed. Run scuro kernel ls -details to inspect the selected kernels before retrying"
fi
if [ -n "${SCURO_GPU_KERNEL_BUNDLE:-}" ]; then
  # shellcheck disable=SC2024
  sudo bin/scuro kernel install gpu < "$SCURO_GPU_KERNEL_BUNDLE" || die "GPU kernel selection failed. Run scuro kernel ls -details to inspect the selections"
fi

# ---------------------------------------------------------------- 3. install
step "Install"
SCURO_UID=$(setup_service_user) || die "Could not set up the scuro service user"
isnum "$SCURO_UID" || die "Could not read the scuro uid"
ok "Service user scuro (uid $SCURO_UID)"
# A host TPM (/dev/tpmrm0, group tss) lets the daemon seal stored secrets to it
# (docs/secrets.md). Optional: without it, secrets are plain 0600 files.
if getent group tss >/dev/null 2>&1; then
  ok "User scuro can use the host TPM (group tss)"
fi

# One line per kind of file: what changed, or that nothing did.
CHANGED=""
for b in scuro scuro-helper scuro-agent; do
  if ! { [ -f "/usr/local/bin/$b" ] && cmp -s "bin/$b" "/usr/local/bin/$b"; }; then
    sudo install -m 0755 "bin/$b" /usr/local/bin/
    CHANGED="$CHANGED $b"
  fi
done
if [ -n "$CHANGED" ]; then ok "Installed to /usr/local/bin:$CHANGED"; else ok "Scuro programs in /usr/local/bin are up to date"; fi

sudo /usr/local/bin/scuro-helper repair-disk-permissions ||
  die "Could not make installed disk templates private. Inspect /var/lib/scuro/images, then retry"

ok "CLI access list: $ETC/users (see scuro user ls)"

# Install completions for all users in the standard shell search paths.
TMP=$(mktemp -d)
for shell in bash zsh fish; do
  case "$shell" in
    bash) completion=/usr/local/share/bash-completion/completions/scuro ;;
    zsh) completion=/usr/local/share/zsh/site-functions/_scuro ;;
    fish) completion=/usr/local/share/fish/vendor_completions.d/scuro.fish ;;
  esac
  bin/scuro completion "$shell" > "$TMP/completion-$shell" ||
    die "Could not generate $shell completion. Check the Scuro binary and retry"
  if ! cmp -s "$TMP/completion-$shell" "$completion"; then
    sudo install -D -m 0644 "$TMP/completion-$shell" "$completion"
  fi
done
ok "Shell completion installed for Bash, Zsh and Fish"

# The units are the same on every host. This host's values go into
# /etc/scuro/helper.env and the firewall's nft drop-in.
setup_unit_settings "$SCURO_UID" "$KVM_GID" "$QEMU_PATH" "$NFT_PATH" || die "Could not write the unit settings in $ETC"
cp packaging/systemd/scuro-helper.service packaging/systemd/scuro-firewall.service "$TMP/"
cp packaging/systemd/scuro.service "$TMP/scuro.service"
if [ "$PEERS" -eq 1 ]; then
  # Routes to VMs on paired hosts (docs/peers.md); pair with: scuro peer pair
  sed -i 's|^ExecStart=.*|& -peers|' "$TMP/scuro.service"
  # No listening port: paired hosts reach this host through its ssh service.
fi
cp packaging/systemd/scuro-gpu@.service packaging/systemd/scuro-gpu-reserve@.service "$TMP/"
UNITS="scuro-firewall.service scuro-gpu@.service scuro-gpu-reserve@.service scuro-helper.service scuro.service"
# Install the watcher even when disabled so peer enable works without reinstalling.
cp packaging/systemd/scuro-firewall-refresh.path packaging/systemd/scuro-firewall-refresh.service "$TMP/"
UNITS="$UNITS scuro-firewall-refresh.path scuro-firewall-refresh.service"
CHANGED=""
for u in $UNITS; do
  if ! cmp -s "$TMP/$u" "/etc/systemd/system/$u"; then
    sudo install -m 0644 "$TMP/$u" /etc/systemd/system/
    CHANGED="$CHANGED ${u%.service}"
  fi
done
if [ -n "$CHANGED" ]; then ok "systemd units updated:$CHANGED"; else ok "systemd units up to date"; fi
# A drop-in with another start command would hide the flags written above.
for u in scuro scuro-helper; do
  for d in $(start_overrides "$TMP/$u.service" "/etc/systemd/system/$u.service.d"); do
    warn "$d replaces the $u start command, so this install's flags are ignored; remove it (docs/hardening.md)"
  done
done

# scuro-gpu@.service runs this root-owned copy, never the one in your checkout. It
# is not enabled: it runs only when asked to, by `scuro gpu take`.
if cmp -s packaging/gpu-host.sh /usr/local/libexec/scuro/gpu-host.sh; then
  ok "GPU hand-off script up to date"
else
  sudo install -D -m 0755 packaging/gpu-host.sh /usr/local/libexec/scuro/gpu-host.sh
  ok "GPU hand-off script updated (/usr/local/libexec/scuro/gpu-host.sh)"
fi

# The uninstaller (scuro uninstall) and the GPU driver build (scuro gpu setup),
# in the same layout as the source directory. Root-owned copies, so neither
# depends on this checkout still being here.
SCRIPTS_CHANGED=0
for f in packaging/uninstall.sh packaging/host-setup.sh packaging/ui.sh images/build-volume.sh \
         images/gpu/build-driver.sh images/gpu/build-nvidia-modules.sh images/gpu/vram-wipe.c; do
  case "$f" in packaging/uninstall.sh|images/*.sh) mode=0755 ;; *) mode=0644 ;; esac
  if ! cmp -s "$f" "/usr/local/libexec/scuro/$f"; then
    sudo install -D -m "$mode" "$f" "/usr/local/libexec/scuro/$f"
    SCRIPTS_CHANGED=1
  fi
done
if [ "$SCRIPTS_CHANGED" -eq 1 ]; then ok "Uninstaller and GPU build files updated"; else ok "Uninstaller and GPU build files up to date"; fi

# The guides, for `scuro help guide NAME` and for reading offline.
# docs/ also holds the Go package that embeds index.json, which is not installed.
if [ -d /usr/local/share/doc/scuro ] && diff -rq -x "*.go" -x index.json docs /usr/local/share/doc/scuro >/dev/null 2>&1; then
  ok "Guides up to date"
else
  sudo rm -rf /usr/local/share/doc/scuro
  sudo install -d -m 0755 /usr/local/share/doc/scuro
  sudo install -m 0644 docs/*.md /usr/local/share/doc/scuro/
  ok "Guides installed in /usr/local/share/doc/scuro (scuro help guide)"
fi

# The image recipes, for scuro build outside a source directory.
DEFAULTS=build/image-defaults.json
[ "$PREBUILT" -eq 0 ] || DEFAULTS=images/defaults.json
SHARE=/usr/local/share/scuro
copy_recipes . "$DEFAULTS" "$TMP/recipes" || die "Could not prepare the image recipes"
if diff -rq "$TMP/recipes" "$SHARE" >/dev/null 2>&1; then
  ok "Image recipes up to date"
else
  sudo rm -rf "$SHARE"
  sudo install -d -m 0755 "$SHARE"
  sudo cp -R --preserve=mode "$TMP/recipes/." "$SHARE/" || die "Could not install the image recipes in $SHARE"
  ok "Image recipes installed in $SHARE (scuro build -list)"
fi

# The custom kernel build script and its configuration, for `scuro kernel build`. Root-owned
# copies, so what builds a guest kernel is what this install shipped.
if [ -d /usr/local/libexec/scuro/kernel ] && diff -rq images/kernel /usr/local/libexec/scuro/kernel >/dev/null 2>&1; then
  ok "Kernel build files up to date"
else
  sudo rm -rf /usr/local/libexec/scuro/kernel
  sudo install -d -m 0755 /usr/local/libexec/scuro/kernel
  sudo install -m 0644 images/kernel/*.config images/kernel/cmdline.txt /usr/local/libexec/scuro/kernel/
  sudo install -m 0755 images/kernel/*.sh /usr/local/libexec/scuro/kernel/
  ok "Kernel build files updated (/usr/local/libexec/scuro/kernel)"
fi

# Image signing: your private key stays in your home directory; the helper
# trusts the public half installed here.
KEYDIR=${XDG_CONFIG_HOME:-$HOME/.config}/scuro
if [ ! -f "$KEYDIR/image-signing.key" ]; then
  bin/scuro image keygen -dir "$KEYDIR" >/dev/null || die "Could not make an image signing key"
  ok "Made the image signing key in $KEYDIR"
fi
[ -f "$KEYDIR/image-signing.pub" ] || die "$KEYDIR/image-signing.pub is missing (the .key is there); restore it or move both away and re-run"
TRUSTED="$ETC/image-keys/$(id -un).pub"
make_dir "$ETC" && make_dir "$ETC/image-keys" || die "Could not create $ETC/image-keys"
if cmp -s "$KEYDIR/image-signing.pub" "$TRUSTED"; then
  ok "Trusted image key up to date ($TRUSTED)"
else
  # A different key there may be the one that signed the images already
  # installed. Replacing it would stop them from starting without a word, so
  # this refuses, as the kernel key step does.
  sudo test ! -e "$TRUSTED" || die "$TRUSTED holds a different key than $KEYDIR/image-signing.pub. Remove it if it is no longer trusted, then retry"
  write_file "$TRUSTED" < "$KEYDIR/image-signing.pub" || die "Could not trust the image key"
  ok "Trusted image key installed: $TRUSTED"
fi

# A prebuilt install makes the debian image available without a build on the host.
# Existing debian images are owned by their publisher or local builder.
IMAGE_READY=0
if [ "$PREBUILT" -eq 1 ]; then
  DEBIAN=/var/lib/scuro/images/debian
  if sudo test -e "$DEBIAN" || sudo test -L "$DEBIAN"; then
    if sudo test -d "$DEBIAN" && ! sudo test -L "$DEBIAN"; then
      IMAGE_READY=1
      for part in manifest.json manifest.sig vmlinuz root.raw; do
        if ! sudo cmp -s -- "$DEBIAN/$part" "release/debian/$part"; then
          IMAGE_READY=0
          break
        fi
      done
    fi
    if [ "$IMAGE_READY" -eq 1 ]; then
      ok "Packaged debian image already installed"
    else
      warn "An existing Debian image was kept. Run scuro image ls to inspect it. See docs/storage.md before upgrading a Debian machine's vault"
    fi
  else
    tar -C release/debian -cf "$TMP/debian.tar" manifest.json manifest.sig vmlinuz root.raw
    # shellcheck disable=SC2024
    sudo bin/scuro-helper publish-image -name debian -create-only < "$TMP/debian.tar" ||
      die "Could not publish the Debian image. Check the error above and rerun the installer from this archive"
    ok "Packaged debian image installed"
    IMAGE_READY=1
  fi
fi

# The shipped debian policy, for both install paths: scuro create -start Debian.
install_debian_policy() {
  case "$(setup_debian_policy images/debian/policy.json)" in
    installed) ok "Debian policy installed in $ETC/policies" ;;
    kept)
      if [ -r "$ETC/policies/debian.json" ]; then
        info "Kept the existing $ETC/policies/debian.json"
      else
        warn "The Debian policy is not readable for $(id -un). Check its permissions as root"
      fi ;;
    *) die "Could not install the Debian policy in $ETC/policies" ;;
  esac
}
if [ "$IMAGE_READY" -eq 1 ]; then install_debian_policy; fi

# swtpm (virtual TPMs) ships an AppArmor profile on Ubuntu and Debian that only
# lets libvirt use it. Scuro adds its VM run directories through the profile's
# own local include, so measured boot works without loosening anything else.
if [ -f /etc/apparmor.d/usr.bin.swtpm ]; then
  if setup_swtpm_apparmor packaging/apparmor/swtpm-scuro; then
    ok "swtpm AppArmor profile allows Scuro's VM directories"
  else
    warn "Could not reload the swtpm AppArmor profile. The Debian machine needs a virtual TPM. Run sudo apparmor_parser -r /etc/apparmor.d/usr.bin.swtpm"
  fi
fi

if [ ! -s /etc/modules-load.d/scuro.conf ] && [ ! -L /etc/modules-load.d/scuro.conf ]; then
  { echo vhost_vsock; [ -n "$ARM" ] || echo vfio-pci; } | write_file /etc/modules-load.d/scuro.conf ||
    die "Could not write /etc/modules-load.d/scuro.conf"
  ok "Kernel modules load at boot"
fi
if [ -n "$ARM" ]; then
  :  # no VM has a GPU
elif sudo modprobe vfio-pci; then
  ok "vfio-pci loaded"
else
  warn "Could not load vfio-pci (GPU guests unavailable)"
fi

# ---------------------------------------------------------------- 4. firewall
step "Firewall"
# Private ranges stay blocked unless asked for: SCURO_ALLOW_INTERNAL=10.1.2.0/24
# lets workloads whose policy has an "internal" rule for that range reach it.
# This host's own services stay blocked unless asked for: SCURO_ALLOW_HOST_PORTS=8080
# lets workloads whose policy has a host_services entry for that port reach it.
setup_firewall bin/scuro "$SCURO_UID" "$PEERS" "$NFT_PATH" 1 "$TMP" || die "The firewall ruleset was not installed"
ok "Ruleset written to $ETC/firewall.nft"
info "VM uids $VM_UID_BASE-$VM_UID_LAST: no IP traffic"
info "Router (uid $SCURO_UID): public TCP, plus DNS to $RESOLVERS"

# ---------------------------------------------------------------- 5. services
step "Services"
service_failure() {
  printf '\n   Recent Scuro service messages\n' >&2
  sudo journalctl -u scuro-firewall -u scuro-helper -u scuro -n 24 --no-pager >&2 || true
  die "$1. Inspect sudo systemctl status scuro-firewall scuro-helper scuro"
}
sudo systemctl daemon-reload || service_failure "Could not reload systemd"
[ "$(daemon_args | peers_in_args)" -eq "$PEERS" ] ||
  die "The effective Scuro service disagrees with the requested peer setting. Inspect systemctl cat scuro before restarting"
# The connection checks try a few public addresses, so that the firewall can be
# seen to work: a VM user tries 1.1.1.1:443 and must be blocked, the host tries
# Cloudflare's IPv6 resolver (2606:4700:4700::1111:443) before and after the
# firewall reload, and the router tries $PROBE_HOST:443. Nothing is sent but a
# TCP handshake. SCURO_PROBES=none skips all of them, and SCURO_PROBE_HOST=NAME
# replaces deb.debian.org (both checked with the host checks above). The
# router's check of this host's own port 22 is a separate safeguard: it stays
# on the host and always runs.
if [ "$PROBES" = on ]; then
  info "Connection checks: a VM user tries 1.1.1.1:443, the router tries $PROBE_HOST:443, the host tries 2606:4700:4700::1111:443. SCURO_PROBES=none skips them"
else
  warn "The connection checks to outside addresses are skipped (SCURO_PROBES=none). The router's check of this host's port 22 still runs"
fi
# Check the same public endpoint before and after reloading the firewall.
# Some hosts have an IPv6 default route but no reliable public IPv6.
ipv6_reach() {
  timeout 5 bash -c ': <>/dev/tcp/2606:4700:4700::1111/443' >/dev/null 2>&1
}
IPV6_BEFORE=none
if [ "$PROBES" = on ] && ip -6 route show default 2>/dev/null | grep -q .; then
  if ipv6_reach; then IPV6_BEFORE=ok; else IPV6_BEFORE=unreachable; fi
fi
SETUP_ERR=$(setup_services "$PEERS" 2>&1) || service_failure "$SETUP_ERR"
i=0
while [ ! -S /run/scuro/daemon.sock ] && [ $i -lt 20 ]; do sleep 0.5; i=$((i + 1)); done
for s in scuro-firewall scuro-helper scuro; do
  if systemctl is-active --quiet "$s"; then ok "$s active"; else bad "$s is not active"; fi
done
if [ "$N_BAD" -ne 0 ]; then
  service_failure "Some Scuro services did not start"
fi

# ---------------------------------------------------------------- 6. debian image
# A source install builds the debian image from this checkout, signed with your
# image key, so its guest agent matches the programs just installed.
if [ "$PREBUILT" -eq 0 ]; then
  if sudo test -e /var/lib/scuro/images/debian || sudo test -L /var/lib/scuro/images/debian; then
    sudo /usr/local/bin/scuro image check debian ||
      die "Existing Debian image failed verification. Inspect sudo scuro image ls, preserve any vaults, repair the image or restore its publisher key, and retry this installer."
    IMAGE_READY=1
  else
    step "Debian image"
    ILOG="$ROOT/build/image.log"
    info "Building the debian image. This takes a few minutes (log: build/image.log)"
    if [ -n "$DOWNLOAD_PID" ]; then
      wait "$DOWNLOAD_PID" || true
      DOWNLOAD_PID=
    fi
    sudo -v || die "Cannot get root access with sudo. Run sudo -v and fix any reported problem"
    if bin/scuro build -y -no-policy debian >"$ILOG" 2>&1; then
      ok "Debian image built and installed"
      IMAGE_READY=1
    else
      tail -n 20 "$ILOG" | sed 's/^/     /'
      die "The debian image build failed (full log: build/image.log)"
    fi
  fi
  [ "$IMAGE_READY" -eq 0 ] || install_debian_policy
fi

# ---------------------------------------------------------------- 7. verify
step "Verify"
if [ -S /run/scuro/daemon.sock ]; then ok "Daemon socket ready"; else bad "Daemon socket /run/scuro/daemon.sock missing"; fi
if CLI_CHECK=$(/usr/local/bin/scuro ps 2>&1); then
  ok "scuro CLI reaches the daemon"
elif printf '%s\n' "$CLI_CHECK" | grep -Fq 'This user may not use Scuro' && sudo /usr/local/bin/scuro ps >/dev/null; then
  info "Scuro is ready, and $(id -un) is not on its preserved CLI access list. Use sudo scuro user add $(id -un) if needed"
else
  printf '%s\n' "$CLI_CHECK" >&2
  bad "scuro ps failed for $(id -un). Check the error above and any systemd drop-ins"
fi
if sudo "$NFT_PATH" list table inet scuro >/dev/null 2>&1; then ok "Firewall table loaded"; else bad "Firewall table inet scuro is not loaded"; fi

# A failed probe setup or a timeout does not confirm that traffic was refused.
probe_blocked() {
  uid=$1; host=$2; port=$3; label=$4
  result=0
  tcp_reach "$uid" "$host" "$port" || result=$?
  case "$result" in
    0) bad "$label connected to $host:$port. Inspect the Scuro firewall before starting VMs" ;;
    3) ok "$label could not connect to $host:$port" ;;
    *) warn "Could not complete the $label connection check (exit $result). Run scuro doctor" ;;
  esac
}
[ "$PROBES" = on ] && probe_blocked "$VM_UID_BASE" 1.1.1.1 443 "VM user"
if grep -Eq 'fib daddr type local tcp dport \{ ([0-9]+, )*22(, | \})' "$TMP/firewall.nft"; then
  info "Host port 22 is allowed by the firewall settings. Skipping the blocked-port check"
else
  probe_blocked "$SCURO_UID" 127.0.0.1 22 "Router"
fi
if [ "$PROBES" = on ]; then
  if tcp_reach "$SCURO_UID" "$PROBE_HOST" 443; then
    ok "Router reached $PROBE_HOST over HTTPS"
  else
    warn "Router could not reach $PROBE_HOST:443. Check this host's internet access and DNS before starting a VM that downloads packages"
  fi
fi

case "$IPV6_BEFORE" in
  ok)
    if ipv6_reach; then
      ok "Host IPv6 still reaches the test endpoint"
    else
      bad "Host IPv6 lost access to the test endpoint after the firewall reload. Check this host's connection and the scuro-firewall service"
    fi ;;
  unreachable)
    warn "The public IPv6 test endpoint did not answer before the firewall reload. Check host IPv6 if it is in use" ;;
esac

# From here on, a power failure must not damage the programs and units above.
sudo sync -f /usr/local/bin "$ETC" /etc/systemd/system /var/lib/scuro ||
  bad "Could not write the installed files to the disk. Check the disk, then run the installer again"

# ---------------------------------------------------------------- summary
if [ "$N_BAD" -ne 0 ]; then
  die "$N_BAD verification check(s) failed. Scuro is installed. Use scuro doctor and the messages above before starting VMs"
fi
W="warnings"; [ "$N_WARN" -ne 1 ] || W="warning"
printf '\n%sInstalled.%s %d ok, %d %s.\n' "$C_OK" "$C_OFF" "$N_OK" "$N_WARN" "$W"
[ -z "$WARNINGS" ] || printf '%s%s:%s%s\n' "$C_WARN" "$W" "$C_OFF" "$WARNINGS"
if [ "$HAD_SCURO" -eq 1 ] && [ "$NEED_KERNEL_BUILD" -eq 0 ] && [ "$NEED_DEBIAN_BUILD" -eq 0 ]; then
  printf '\nKernels, images and VMs were kept. Bring them up to date with: scuro upgrade\n'
elif [ "$IMAGE_READY" -eq 1 ] && [ -r "$ETC/policies/debian.json" ]; then
  printf '\nStart your first VM (its first start downloads Debian packages):\n'
  if ! ls "$HOME"/.ssh/id_*.pub >/dev/null 2>&1; then
    printf '   ssh-keygen -t ed25519      (makes the SSH key you log in with)\n'
  fi
  printf '   scuro create -start Debian\n'
  printf '   scuro ssh Debian\n'
  printf 'Or open scuro dashboard, press n on Machines and choose the debian image.\n'
fi
printf '\nIn an open Bash terminal, enable completion with: source <(scuro completion bash)\n'
