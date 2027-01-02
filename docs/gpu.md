# GPUs

Scuro can assign a complete GPU to one VM through VFIO passthrough. A compatible driver runs inside the guest. On supported NVIDIA configurations with wiping enabled, the guest agent wipes GPU memory before the workload starts. It attempts another wipe at clean shutdown.

GPU passthrough is experimental. The prebuilt alpha packages supply a CPU kernel.

## Supported GPUs

GPU VMs need an NVIDIA GPU of the Turing generation or newer: the GeForce GTX 16 and RTX 20 series and later, and the
professional and data center cards of the same generations. The hardware tests use a GeForce RTX 3070.

Scuro does not support GPUs from AMD, Intel or other makers, or older NVIDIA cards. It has no guest driver and no memory
wipe for them. On a host with one of these cards, or with no graphics card:

- CPU VMs work as usual, because they do not use the GPU. Scuro leaves the card and the desktop alone.
- `scuro gpu ls` shows the card as `unsupported`, and `scuro doctor` says that only CPU VMs can run.
- `scuro gpu setup`, `take` and `reserve` refuse the card before they change anything. A VM whose policy asks for it does
  not start, even with the memory wipe off.

A host can have both, such as a processor with Intel or AMD graphics and an NVIDIA card. Only the NVIDIA card can go to
a VM, and `auto` and `scuro gpu take` choose it without its address.

## Before you assign a GPU

- **The host loses the card while a VM has it.** On a machine with one GPU, that means the local desktop stops and the
  screen goes dark. Before you assign the GPU of the display, connect to the host over SSH and check that `sudo` works there.
- You need an IOMMU (VT-d or AMD-Vi) turned on, and the card in its own IOMMU group (`scuro doctor` checks).
- You need a [supported GPU](#supported-gpus) on a Linux host. WSL2 can run only CPU VMs.
- Passing several cards to one VM is supported, but without the memory wipe (see [memory wipe](#memory-wipe)).

## One-time setup

The default GPU path is the [Debian machine](debian.md) with the `gpu` guest kernel and a signed
NVIDIA **driver volume**, so it needs no GPU image of its own. Images with the driver built in are
[further below](#your-own-gpu-image).

1. [Install Scuro](getting-started.md) and check it with `scuro doctor`.
2. Install the tools for the kernel, modules, and signed driver volume. On Debian or Ubuntu:

   ```sh
   sudo apt install build-essential binutils bc bison cryptsetup-bin curl dpkg erofs-utils \
     flex gnupg gpgv kmod libelf-dev libssl-dev openssl perl pkg-config xz-utils zstd
   ```

   On Fedora:

   ```sh
   sudo dnf install make gcc binutils bc bison curl dpkg erofs-utils flex gnupg2 kmod \
     elfutils-libelf-devel openssl-devel openssl perl pkgconf-pkg-config veritysetup xz zstd
   ```

   On Arch:

   ```sh
   sudo pacman -S base-devel bc cryptsetup curl erofs-utils gnupg kmod libelf openssl \
     perl xz zstd
   ```

   Check that `dpkg-deb` is on your path. If it is missing, use `pacman -F dpkg-deb` to
   find a provider in your configured repositories, or install it from a source you trust.

   On another distribution, install the packages that give these programs: `make`, `cc`, `gcc`,
   `strip`, `flex`, `bison`, `bc`, `perl`, `pkg-config`, `openssl`, `zstd`, `xz`, `modinfo`, `curl`,
   `gpg`, `gpgv`, `dpkg-deb`, `mkfs.erofs` and `veritysetup`, and the development files for libelf
   and OpenSSL. You also need `sha256sum`, `flock` and `sudo`.

   With `-keep-kernel`, GPU setup skips the kernel build. It still needs `make`, `cc`, `strip`,
   `modinfo`, `curl`, `gpg`, `gpgv`, `dpkg-deb`, `sha256sum`, `flock`, `mkfs.erofs`, `veritysetup` and `sudo`.

   Run GPU setup as your normal user. It checks the tools and keys before it compiles. If there is no local image key, it can create one. It then asks for `sudo` to trust its public key for NVIDIA driver volumes:

   ```sh
   scuro gpu setup
   ```

   If GPU setup reports that the local image signing key uses the old signature format, move both
   key files named in the message to a backup directory. Run the same `scuro gpu setup` command
   again to create a replacement key.

   It builds the GPU kernel (signed with your kernel key, like the CPU kernel), builds NVIDIA's
   open kernel modules for that kernel and signs them with the kernel build's key, builds and installs the signed
   driver volume that carries them, selects the kernel, and writes `~/.config/scuro/policies/debian-gpu.json`. The
   kernel is selected after its driver is installed, so GPU VMs can start during the setup. It needs no source
   directory: a package or the installer keeps the build scripts in `/usr/libexec/scuro` or `/usr/local/libexec/scuro`,
   and their work goes to `~/.cache/scuro`.

   `scuro gpu setup -h` shows the default NVIDIA driver version; `-driver VERSION` picks another. The modules are
   signed with the key of one kernel build, so run `scuro gpu setup` again after every GPU kernel update
   and after a change of the driver version. `scuro upgrade` does this when one of them is out of date. Setup builds a new kernel only when a newer release of the tested
   Linux series exists or the kernel options changed. Otherwise it reuses the selected signed kernel and its matching
   local build. `-keep-kernel` reuses them without that check, and `-rebuild-kernel` always builds.

   Scuro keeps downloaded NVIDIA packages by checksum for 30 days after their last use.
   If the kernel is built but not selected, install the signed bundle with `scuro kernel install` before you try again.
   The module build uses Ubuntu's `/usr/src/nvidia-VERSION` source if installed. Otherwise,
   for the default version it downloads the exact commit from NVIDIA's verified release tag.
   [Kernel and module pairing](kernel.md#nvidia-kernel-and-module-pairing)

3. Check the `debian-gpu` policy. It names the `debian` image (`image.name`), so the VM boots that image. An
   existing `debian-gpu.json` is kept, and setup warns when it names no image: add `"name": "debian"` to its
   `"image"` section, or add `-image debian` to the `create` command below. Its `"card": "auto"` assigns the card and its functions in the same IOMMU group. Scuro rejects the group if it contains a device from another PCI slot, except for bridges. On a host with several supported cards, give the card you want to Scuro with `scuro gpu take ADDRESS`, or put its address from `scuro gpu ls` in `gpu.card`. Use `gpu.devices` if you intend to give the VM every non-bridge device in a shared group.

## Run the Debian machine with the GPU

```sh
scuro gpu take                        # stops the desktop and hands the card to Scuro (use SSH)
scuro create -start -from debian-gpu "Debian GPU"
scuro ssh debian-gpu nvidia-smi
scuro stop debian-gpu
scuro gpu give                        # gives the card back and restarts the desktop
```

The next time, start the same VM with `scuro start debian-gpu`.

`nvidia-smi` lists your card. The root helper resets the card when the VM stops, and you can use it again immediately.
`scuro gpu ls` shows if a card is free, in use by a VM, or can still have data of a VM. After a failed cleanup, the card
is locked (`quarantined`).

`take` refuses while a desktop session or a CUDA process uses the card and names the process. `give` refuses while a VM
has the card. `scuro gpu take` and `give` ask for your password. `sh packaging/gpu-passwordless.sh on` lets you skip
that. Processes that run as your user can then stop the desktop and assign the GPU. Use `off` to disable this permission.

### If the card has a monitor

If a monitor is plugged into the card, `scuro gpu take` says so and asks before turning it off. It also starts a
60-second recovery timer: unless you run `scuro gpu keep` (from SSH or another machine, since the monitor is dark), the
card goes back to the host and the desktop returns. If you cannot log in to the host, wait for one minute.

In a script, use `scuro gpu take -y`. It does not ask and does not start the timer. Without `-y`, a script cannot take a
card with a monitor. `scuro gpu ls` lists the monitors it found, and `scuro report -json` has them in `displays`.

Monitors are detected from the kernel's connector status, so a driver that reports none (for example NVIDIA without
modesetting) is not detected. The check does not protect a monitor on a card already on vfio-pci.

### If the desktop uses another card

On many laptops and desktops the monitor is on the graphics of the processor, and the NVIDIA card has none. `take`
still stops the desktop, because the desktop keeps the NVIDIA driver in use. It tells you this and asks first. In a
script, it needs `-y`. No recovery timer starts, because the monitor stays on. `scuro gpu give` starts the
desktop again.

### More than one card

If the host uses one supported card, `take` chooses it. If the host uses more than one, `take` lists them. Then give the
address of one card:

```
scuro gpu take 0000:02:00.0       # addresses are in: scuro gpu ls
scuro gpu give 0000:02:00.0       # give back one card (plain `give` returns all that were taken)
```

When another card uses the same host driver (for example two NVIDIA cards), `take` moves only the chosen card to vfio-pci and
leaves the other with its driver. It stops the desktop only if the chosen card has a monitor, and it refuses if a
process has the card's device files open. This card stays ready for VMs when a VM ends, until you run
`scuro gpu give`. For several VMs with one card each, put each card's address in that VM's policy (`gpu.card`), take every card, then
start the VMs.

To have a card ready for VMs at every boot:

```
sudo scuro gpu reserve 0000:02:00.0       # takes effect at the next boot
sudo scuro gpu unreserve 0000:02:00.0     # the host uses it again after its next start
```

A reserved card moves to vfio-pci before the desktop starts, so its monitors stay dark. Reserving the only card removes
the local display, and the command asks first when a monitor is attached. If the host still uses the card after a
start, read the reason in the log: `journalctl -u 'scuro-gpu-reserve@*'`.

The hardware tests use one card. Several cards in one host are not tested.

## How the driver volume works

The policy selects the GPU kernel and the driver volume, and the guest loads the driver from the volume:

- `"boot": {"kernel": "gpu"}` starts the image on the host's selected signed GPU kernel (`scuro kernel ls`)
  instead of the kernel it was built with.
- `"gpu": {"driver": "auto"}` selects an installed driver volume for the selected GPU kernel.
  Scuro prefers a volume that matches the GPU's device ID. Otherwise, it selects the newest volume for that kernel.
  A name such as `"nvidia-595-112-07-0123456789abcdef-r1-ga10x"` selects that volume. The guest mounts it read-only at `/driver`. Its
  modules load before anything else runs, then module loading is switched off as usual. A driver built for another
  kernel is refused at boot.

GPU setup makes one driver volume per card generation (`images/gpu/build-driver.sh` does the work). Names include the NVIDIA version, a prefix of the exact
kernel hash and the revision of the files that Scuro adds. Each volume holds NVIDIA's kernel modules (signed for that one GPU kernel), the firmware, the parts of
NVIDIA's user space CUDA programs use (`libcuda` with its PTX and NVVM compilers, NVML, `nvidia-smi`) and Scuro's memory
wipe tool, for one driver version. The volume excludes OpenCL, OptiX, video decoding, and the CUDA debugger.
`LIBS="libnvcuvid"` adds a library back when the volume is built for the first time. The script checks NVIDIA's archive key against a fixed fingerprint, the
package index against the signed `Release` file and every package against the index. The volume is signed like an
image and checked block by block by dm-verity in the guest.

The source of the kernel modules comes from NVIDIA's repository on GitHub. For the default driver version Scuro names
the exact commit. For another version it takes NVIDIA's tag, which has no checksum, and the build says so.

Inside the machine, `nvidia-smi` is on the `PATH` and programs find `libcuda.so.1` through
`/etc/ld.so.conf.d/scuro-driver.conf`, which Scuro rewrites at every start. Install CUDA libraries or anything else
with `apt` as usual.

Do not install NVIDIA's own driver packages. Scuro supplies the driver from the volume.
To change the driver, change the volume in the policy.

To update the GPU kernel or the driver, run `scuro gpu setup` again: it builds the kernel if a newer one exists, then the matching NVIDIA modules and driver volumes.
GPU setup never replaces an installed driver volume, because an encrypted vault opens only with the exact volume that it was set up with. When a new
version of Scuro adds newer files, such as the wipe tool, the volume gets the next revision and a name of its own, and `scuro upgrade` lists the driver as out of date.
A build of an installed revision can have different files, for example after an update of the compiler. Setup then keeps the installed volume and says so.
Keep the previous driver volumes while a machine or backup uses them. `scuro vault upgrade NAME` lets a machine with an
encrypted vault use the new kernel and driver. As long as the vault still has its previous key, `scuro start -recover NAME` can start the previous pair.

The memory wipe runs before anything of the machine's own system starts, and again when the machine stops.

## Your own GPU image

`scuro build -nvidia VERSION` builds a native image with the driver inside it, for a workload that runs on a read-only
root as an unprivileged user ([building images](images.md)). The driver's user space and firmware come from NVIDIA's
own Debian archive at exactly that version, which Scuro checks against a fixed key fingerprint. CUDA libraries come from Debian's
`non-free`. The rest of the image comes from the pinned Debian snapshot. Rebuild the image after any Scuro update that
changes the guest agent.

For a native GPU workload, write a spec with `"kernel": "gpu"` and `"nvidia": "VERSION"`
([building images](images.md)). To check driver and device visibility in a Debian VM, run
`scuro ssh debian-gpu nvidia-smi` after you [start the Debian GPU machine](#run-the-debian-machine-with-the-gpu).

## Models and services

Large files such as models belong in signed read-only volumes (`images/build-volume.sh`). A policy attaches them with
`volumes`. The guest checks every block as it reads, and cannot write to the volume or run programs from it
([storage](storage.md#read-only-volumes)). For example, `sh images/build-volume.sh my-model DIR` makes a signed volume
of a model directory, and `"volumes": [{"name": "my-model", "mount": "/models"}]` in a policy mounts it.

A VM can also be a long-running service that the host and other VMs reach, such as a model server (for example
llama.cpp's `llama-server`) in a copy of the Debian GPU machine. Copy `~/.config/scuro/policies/debian-gpu.json` to
`model-server.json` in the same directory, set its `name` to `model-server`, and add the server's port to its `listen`
rule, naming `host` and any VM that may call it. The copy keeps `"image": {"name": "debian", ...}`, so it boots the Debian image:

```json
"listen": [ { "port": 22, "from": ["host"] }, { "port": 8080, "from": ["host", "agent-box"] } ]
```

Then start it, start the server inside it, and forward the port:

```
scuro gpu take
scuro create -start -from model-server "Model Server"
scuro forward -d model-server 8080         # opens 127.0.0.1:8080 on the host
```

Requests carry the key `scuro forward` made for this run (in `~/.config/scuro/forward-NAME-PORT.key`):

```
curl http://127.0.0.1:8080/v1/chat/completions -H 'Content-Type: application/json' \
  -H "Authorization: Bearer $(cat ~/.config/scuro/forward-model-server-8080.key)" \
  -d '{"messages":[{"role":"user","content":"Hello"}]}'
```

`scuro forward` listens on loopback only, runs as you rather than as the daemon, and works only if the VM's `listen`
rule names `host`. Each run makes a new key, readable only by your user and deleted when the forward stops. Without the
key, requests get 401. Requests must also use a local `Host` name, so a web page cannot use the port (DNS rebinding).
For VM-to-VM connections, the caller's `routes` and the server's `listen` rules must both
allow the connection. The host forward's bearer key does not apply to these routes.

For protocols other than HTTP, `-raw` forwards TCP without a key. Any local program can connect.

To keep background forwards active after logout, run `loginctl enable-linger` once. VMs continue to run after logout.
`scuro forward ls` shows them and `scuro forward stop NAME PORT` ends one.

## Memory wipe

GPU memory can keep the data of a VM after the VM stops. On supported NVIDIA
configurations, the guest agent wipes the card before the workload runs and
attempts a second wipe after the workload exits. If the startup wipe fails,
the VM stops before running the workload.

The wipe tool writes zeros to all GPU memory that it can get, and reads samples
back. After each VM, the root helper records that the card can still have data,
also after a clean shutdown. It does not rely on a message from the guest. Test
the reset and the wipe with your card and driver before you rely on them.

Each VM has its own UID on the host. If the root helper cannot finish the
cleanup after a VM, it does not use this UID for another VM. It keeps a file for
the UID in `/var/lib/scuro/vm-uid-guards`, and writes the VM, the UID and the
devices to its journal. If the GPU was not released, the card stays locked
(`quarantined`). A restart of the root helper does not change this. To repair it:

1. Stop Scuro, and read `sudo journalctl -u scuro-helper`.
2. Make sure that the old processes are gone, and that the files of this VM belong
   to root again.
3. Reset the locked devices. A reboot of the host also resets them.
4. Delete only the file of this UID, then start Scuro again.

| Where | Setting | Effect |
|---|---|---|
| Policy | `gpu.vram_wipe` left out | Wipe (default) |
| Policy | `gpu.vram_wipe: "required"` | Wipe even if the host turned it off |
| Policy | `gpu.vram_wipe: "off_insecure"` | This VM skips both wipes. The next VM with the wipe on wipes the memory when it starts |
| Helper | `-insecure-no-vram-wipe` | No wipe for any VM that does not say `required` |

The root helper logs a warning each time a VM starts with the wipe off.

Limits:

- The wipe tool uses CUDA, so it exists only for the [supported GPUs](#supported-gpus).
- The tool selects CUDA device 0, so a VM with cards in more than one PCI slot is refused unless the wipe is off. A
  card and its audio function in the same slot are fine.
- Memory the driver keeps for itself (firmware and page tables, usually well under 5%) cannot be allocated, so it is not
  zeroed. The wipe cannot verify the contents of that memory.
- A killed VM leaves its data in the card until the next GPU VM's first wipe. In between, the card is with the host.
- This does not protect against a malicious host. That needs confidential-computing hardware, which Scuro does not use yet.

## When something goes wrong

| What you see | Meaning | What to do |
|---|---|---|
| `a desktop session is running` | `take` does not take the card while a desktop session runs | Stop it (`sudo systemctl stop display-manager`) and try again |
| `could not unload nvidia_uvm` | A process still has `/dev/nvidia*` open | Run `sudo fuser -v /dev/nvidia*` to identify the process. Stop that process. |
| `driver of the running kernel is not installed any more` | An update removed the driver that `give` needs for the host | Reboot the host |
| `in use by the host nvidia driver` | `scuro start` before `scuro gpu take` | Run `scuro gpu take` |
| `in use by NAME` after the VM stopped | The root helper could not release the card and keeps it locked | Read `sudo journalctl -u scuro-helper -n 40 --no-pager` and follow the [cleanup recovery](#memory-wipe) procedure |
| Empty console, VM keeps running | The kernel of the guest did not start | Read the journal of `scuro-helper`: `sudo journalctl -u scuro-helper -n 40 --no-pager` |
| `Failed to initialize NVML` | The driver in the guest could not open the card | Read the full `scuro logs` output |
| `is not supported` or `no supported GPU` | The card is not an NVIDIA GPU of the Turing generation or newer | Use CPU VMs, or a host with a [supported GPU](#supported-gpus) |
| `no installed nvidia driver volume fits` or `was built for another kernel` | No driver volume matches the card and the selected GPU kernel | Run `scuro gpu setup` |
| `The selected GPU kernel does not verify` | Its publisher is not trusted on this host | Run `scuro gpu setup` to build and select a new one |
| `image X is not signed` | The image has no signature | `scuro image sign X` |
