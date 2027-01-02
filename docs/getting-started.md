# Getting started

Use this guide to install Scuro on an x86-64 or 64-bit ARM Linux host, start the supplied Debian VM, and connect to it over SSH.

Check the [release notes](https://github.com/frizzoot/Scuro/releases) for qualified hosts, then choose one of these options:

- [Install a distribution package](#quick-start-from-a-package) if the release lists one for your distribution.
- [Install the standalone archive](#quick-start-from-the-archive) if your host meets the requirements but has no matching package.
- [Build from source](#quick-start-from-source) if you want to sign the guest kernel and the Debian image with your own keys.

After installation, [try one isolated task](recipes.md#try-one-isolated-task) with the supplied Debian image. The exercise shows how to check a network rule and copy a result back to the host.

## What you need

- An x86-64 computer with hardware virtualization (Intel VT-x or AMD-V), running Linux.
  `ls /dev/kvm` should find a file. A 64-bit ARM computer such as the Raspberry Pi 5 works for
  CPU VMs, with [some limits](#arm-computers).
- systemd, cgroup v2, and nftables on the host.
  The CPU-only WSL2 path on Windows 11 is experimental (see [WSL2](#windows-with-wsl2)).
- No GPU is necessary. CPU VMs run on a host with any graphics card, or with none. GPU VMs
  need a [supported NVIDIA GPU](gpu.md#supported-gpus).
- An SSH key on your account. Run `ls ~/.ssh/id_*.pub` to find it. If you need a key, run `ssh-keygen -t ed25519`.
- Allow at least 8 GiB of free disk space for a package install and first Debian boot.
  The first VM alone needs 6144 MiB for its vault and 128 MiB for scratch. Both are under
  `/var/lib/scuro` by default. If those directories are on separate filesystems, check each
  with `df -h`. For a source build, also allow about 20 GiB on the build filesystem.

Use Ubuntu 26.04 for the documented NVIDIA setup. The Scuro engine needs a Linux host.
On Windows 11, install the engine in [WSL2](#windows-with-wsl2). macOS is not supported.

[Scuro Desktop](https://github.com/frizzoot/Scuro-Desktop) is a separate, optional
download. After you install Scuro, you can [manage your VMs in a graphical
interface](desktop.md) on Linux or Windows 11.

## Quick start from a package

Open the [release](https://github.com/frizzoot/Scuro/releases) and download three files into one
empty directory: the package for your host (`.deb`, `.rpm` or `.pkg.tar.zst`), `SHA256SUMS` and
`SHA256SUMS.sshsig`. For [64-bit ARM](#arm-computers) there is only a `.deb`, and its name ends in `_arm64.deb`. Keep the file names, because the signed list uses them.

Save the release signing key in the same directory and compare its fingerprint, as
[Get the signing key](release.md#get-the-signing-key) says. On Arch, update the system with
`sudo pacman -Syu` first. Then check the package and install it. Set `package` to its file name:

```sh
package='REPLACE_WITH_EXACT_DOWNLOADED_FILENAME' &&
printf 'frizzoot %s\n' "$(cat scuro-tag-signing.pub)" > scuro-signers &&
ssh-keygen -Y verify -f scuro-signers -I frizzoot -n scuro-release \
  -s SHA256SUMS.sshsig < SHA256SUMS &&
grep -F "  $package" SHA256SUMS | sha256sum -c - &&
case "$package" in
  *.deb) sudo apt install "./$package" ;;
  *.rpm) sudo dnf install "./$package" ;;
  *.pkg.tar.zst) sudo pacman -U "./$package" ;;
  *) echo "Unsupported package format" >&2 && false ;;
esac
```

Nothing is installed when a check fails. For a stricter check, build the verifier from the
[signed source](release.md#verify-the-release-tag).

The package installs Scuro, the signed `cpu` guest kernel, the signed `debian` bootstrap image and
the `debian` policy. The GPU kernel and driver are not in the package. Build them
with `scuro gpu setup` ([GPUs](gpu.md)).

Then [start your first VM](#start-your-first-vm).

### What the package does

- Installs programs to `/usr/bin`, helper scripts and the GPU build files to
  `/usr/libexec/scuro`, units to `/usr/lib/systemd/system`, and the guides to
  `/usr/share/doc/scuro` (`scuro help guide`).
- The post-install script creates the `scuro` user and writes the host-specific helper and firewall settings.
  It installs the keys, guest kernel, and Debian image. It enables and starts the services.
- On first install through `sudo`, it lets that user run Scuro. Reinstalls and
  upgrades keep the current access list. Manage it with `sudo scuro user add NAME`
  and `sudo scuro user rm NAME`.
- Stop your VMs before upgrading or removing Scuro. Debian and RPM packages
  check before replacing files. On Arch, a pacman hook does the same check.
- Removing the package stops the services. Settings, keys, images and vaults
  stay in `/etc/scuro` and `/var/lib/scuro`. The package leaves the selected
  kernel and existing Debian image in place.
- At the end, the package checks the signature, the kernel and the release of the Debian image.
  No VM can start before this check is successful. If it fails, run
  `sudo scuro image check debian`, correct the problem that it shows, and install the same
  package again. If you install the package into a system that is not running, run this command
  after the first start of the services.

If a service fails during setup, check `sudo journalctl -u scuro-firewall -u scuro-helper -u scuro -n 30`.
A package upgrade keeps the selected kernel, the images and the VMs. `scuro upgrade` brings
them up to date with the new version ([Upgrading](upgrade.md)).

### A package install that did not finish

A full disk, a power failure or an interrupted package manager can stop an installation before it is complete.
Some files are then new and others are old, so Scuro starts no VM until the installation is complete. `scuro start` and
`scuro doctor` say "A Scuro package install is not finished", or "The last Scuro install did not finish"
after a reboot of the host. VMs, vaults and settings do not change. If the power fails before the first
new file is installed, the old version continues to work.

1. Correct the problem that the package manager printed. For example, free some disk space.
2. Run the same install command again. On Debian and Ubuntu, `sudo dpkg --configure scuro` is enough if the
   package was already unpacked.
3. Run `scuro doctor`. `scuro version` and `scuro report -summary` show the installed and the running version.

To go back to the version that was installed before, install its package file instead. Do this only if the new
version has not started yet, because it can change the saved data:

| Host | Command |
|---|---|
| Debian or Ubuntu | `sudo apt install --reinstall --allow-downgrades ./FILE` |
| Fedora | `sudo dnf reinstall ./FILE` |
| Arch Linux | `sudo pacman -U ./FILE` |

If the install says that a file such as `/etc/scuro/kernel-keys/scuro-release.pub` is empty or damaged, or that
its directory is missing, it does not restore the key, because root may have removed it on purpose. The message shows
two commands: one trusts the key again, and the other continues without the key. Run one of them, then install
again. A first install that did not finish is completed without a question.

## Quick start from the archive

Install the host tools with the package manager first. On Ubuntu or Debian:

```sh
sudo apt install qemu-system-x86 nftables swtpm cryptsetup-bin openssh-client e2fsprogs
```

Download `scuro-cpu-x86_64.tar.gz`, `SHA256SUMS` and `SHA256SUMS.sshsig` from the
[release](https://github.com/frizzoot/Scuro/releases) into an empty directory. Save the release
signing key there and compare its fingerprint, as [Get the signing key](release.md#get-the-signing-key)
says. On a [64-bit ARM computer](#arm-computers),
install `qemu-system-arm` in place of `qemu-system-x86`, and use `scuro-cpu-arm64.tar.gz` below.
Then, as your normal user:

```sh
archive=scuro-cpu-x86_64.tar.gz &&
printf 'frizzoot %s\n' "$(cat scuro-tag-signing.pub)" > scuro-signers &&
ssh-keygen -Y verify -f scuro-signers -I frizzoot -n scuro-release \
  -s SHA256SUMS.sshsig < SHA256SUMS &&
grep -F "  $archive" SHA256SUMS | sha256sum -c - &&
tar -xzf "$archive" &&
cd scuro &&
sh packaging/install.sh --prebuilt
```

Then [start your first VM](#start-your-first-vm).

The archive holds the Scuro programs, the signed CPU kernel, the signed `debian` bootstrap image, the
Debian policy, the installer, the uninstaller, the files `scuro gpu setup` uses, the guides
and the optional Scuro skill.

The installer asks for sudo when it needs it. On a fresh host it trusts the release keys in
`packaging/keys` as `scuro-release.pub` (kernels and the `debian` image only). It checks
both signatures, compares the signed kernel hashes and verifies the image's dm-verity data
before it changes the host. A host that already has publisher keys keeps them. Add the
release keys yourself in that case ([kernel trust](kernel.md#install-a-signed-release),
[image trust](images.md#limit-a-key-to-some-image-names)).

The extracted directory also carries the image specs. With `debootstrap` and the Debian archive
keyring installed, `scuro build -y debian` rebuilds the Debian image from that directory on the
selected CPU kernel. The optional `base` and `workbench` images build in an isolated VM, from
any other directory: `scuro build -y workbench` ([optional images](images.md#optional-images)).

## Quick start from source

### 1. Install the tools

On Ubuntu or Debian:

```sh
sudo apt install git make golang-go qemu-system-x86 nftables swtpm openssh-client \
  cryptsetup-bin erofs-utils debootstrap debian-archive-keyring iproute2 kmod \
  util-linux e2fsprogs curl xz-utils gcc flex bison bc zstd gnupg perl libelf-dev libssl-dev
```

On Fedora:

```sh
sudo dnf install git make golang qemu-system-x86-core nftables swtpm openssh-clients \
  veritysetup erofs-utils debootstrap debian-keyring iproute kmod util-linux e2fsprogs \
  curl xz gcc flex bison bc zstd gnupg2 perl elfutils-libelf-devel openssl-devel
```

On Arch:

```sh
sudo pacman -S git make go qemu-system-x86 nftables swtpm openssh cryptsetup \
  erofs-utils debootstrap debian-archive-keyring iproute2 kmod util-linux e2fsprogs \
  curl xz gcc flex bison bc zstd gnupg perl libelf openssl
```

`sh packaging/install.sh --check` lists anything still missing, with the package names for
your system.

**Go.** The distribution's Go (1.21 or newer) is enough. The build pins one exact Go release
(the `GOTOOLCHAIN` line of the `Makefile`), and Go downloads it on first use and checks it
against Go's checksum database. To avoid that download, install that exact release from
[go.dev/dl](https://go.dev/dl/) and put its `bin` directory first on your `PATH`; the build then
uses it as it is. The source route also downloads the Linux source and Debian's packages, so it
needs network access. On a host without one, use a [package](#quick-start-from-a-package) or the
[archive](#quick-start-from-the-archive).

### 2. Install Scuro

```sh
git clone --branch v0.1.0-alpha.4 --depth 1 https://github.com/frizzoot/Scuro.git &&
cd Scuro &&
sh packaging/install.sh
```

This gets the newest release. Git reports a "detached HEAD" state, which is normal for a release.
The `main` branch has the unfinished next version. To test it, leave out `--branch v0.1.0-alpha.4`.

The installer asks for your sudo password when it needs it, so do not run it with `sudo`.
The installer checks the host and builds the programs. It compiles and signs the `cpu` guest kernel.
Allow 2 to 10 minutes for this step, plus the download. The installer builds the signed `debian` bootstrap image.
It downloads the Debian packages while the kernel compiles.
It installs and checks the services and host firewall. It also creates two signing keys in
`~/.config/scuro/`: `kernel-signing.key` for your kernels and `image-signing.key` for your
images. Back them up and never share them.

To skip the kernel build, give the installer a signed kernel bundle you trust:
`SCURO_CPU_KERNEL_BUNDLE=/path/scuro-kernel-cpu.tar sh packaging/install.sh`.

## Start your first VM

Create the Debian VM and log in:

```sh
scuro create -connect Debian
```

On first start, the signed `debian` bootstrap image starts the guest agent. It downloads
and verifies Debian packages and installs a writable system in the VM's encrypted vault.
Installation takes several minutes and needs internet access to the Debian package servers.
The supplied policy permits these downloads and gives the VM a 6 GiB vault and a 128 MiB
scratch disk. Later starts use the installed system. In the VM, you can use `sudo`.

While waiting for SSH, Scuro shows the latest console message. Press Ctrl-C to cancel
the connection attempt. Debian continues installing. Run `scuro ssh Debian` to reconnect.
Type `exit` to disconnect: the VM keeps running. `scuro create -start Debian` creates and
starts the VM without logging in. [The Debian machine](debian.md)

`create -connect` checks the SSH port in the policy, the `ssh` client and the terminal before
it saves anything. If the VM restarts or another VM gets its name while Scuro waits, the connection
stops with an error.

## Default names

The first-boot example uses `debian` for three things: the supplied image, the installed policy, and the hostname of the VM it creates. `Debian` is the VM's label, the name you see. Commands take the label or the hostname, and this guide uses the label. A VM path in `scuro cp` (`debian:/tmp`) and the VM's address (`debian.scuro`) use the hostname, which stays the same when you change the label. The policy is installed at `/etc/scuro/policies/debian.json`. The VM boots the signed `cpu` guest kernel.

`scuro create LABEL` copies the policy called `debian` unless `-from NAME` names
another, and boots the image with the policy's name. Pass `-image IMAGE` to choose
a different image. Every VM it makes is new, with a hostname made from the label.
To start a saved VM again with its saved policy, use `scuro start VM`, where VM is
its label or hostname.

Scuro checks your policies in `~/.config/scuro/policies/` before the system
policies in `/etc/scuro/policies/`.

## Everyday commands

```
scuro ps                                   # what is running and how it is protected
scuro ssh Debian                           # log in
scuro logs Debian                          # what the VM printed
scuro stop Debian                          # shut down cleanly
scuro start Debian                         # start it again, same policy
scuro dashboard                            # all of this in a terminal UI
```

To check file copy, run this block while the Debian VM is running. It makes
a temporary text file on the host, copies it over SSH, and reads it in the VM.

```sh
(
  note=$(mktemp) || exit
  trap 'rm -f -- "$note"' EXIT
  printf 'Hello from the host\n' > "$note" &&
  scuro cp -transport ssh "$note" debian:/tmp/scuro-note.txt &&
  scuro ssh Debian cat /tmp/scuro-note.txt
)
```

What you install with `apt` stays in the VM's vault between starts.
[Dashboard guide](dashboard.md) · [Shell completion](cli.md#shell-completion)

## Check that your work is kept

Do this once to see what stays in the VM. On the host, log in:

```sh
scuro ssh Debian
```

In the VM, write a file in your home directory, then leave:

```sh
printf 'workspace survived\n' > "$HOME/scuro-welcome.txt"
exit
```

On the host, stop the VM, see it in the list of saved VMs, start it again and read the file:

```sh
scuro stop Debian &&
scuro ps -a &&
scuro start Debian &&
scuro ssh Debian cat scuro-welcome.txt
```

Expect `workspace survived`. `scuro ps` shows running VMs only, and `scuro ps -a` also shows
saved VMs that are stopped. Use `scuro start Debian` for a stopped VM: it uses the saved policy.
For a running VM, use `scuro ssh Debian` directly.

## Decide what a VM may reach

A VM has no network card. It reaches only what its policy grants, through the policy router on
the host. The `debian` policy allows the Debian software sources (read-only) and SSH
from the host. To change what this VM may reach, save the policy it runs with to a new file, and keep a
second copy to go back to:

```sh
work=$(mktemp -d) &&
scuro policy save Debian "$work/debian.json" &&
cp "$work/debian.json" "$work/original.json" &&
echo "Policy file: $work/debian.json"
```

Edit the file in the same terminal, check it, and preview the change. The preview lists each rule that
the change adds or removes, and changes nothing:

```sh
"${EDITOR:-vi}" "$work/debian.json" &&
scuro policy check "$work/debian.json" &&
scuro policy apply -dry-run Debian "$work/debian.json"
```

When the preview shows the change you want, apply it and answer the question:

```sh
scuro policy apply Debian "$work/debian.json"
```

To go back, apply `"$work/original.json"` the same way. The change is for this VM only. New VMs made
from `debian`, including those created by `scuro try debian`, still start from the template in `/etc/scuro/policies`.
To make your file the template for your new VMs, copy it to `~/.config/scuro/policies/debian.json`
as a separate step. Each later `create` and `try` with that name then uses your file instead of the
system template.

Network rules can change while the VM is running. For CPU, memory or other boot settings,
stop the VM, apply the policy to its saved definition, then run `scuro start Debian`.
For a new launch by name, Scuro looks in `SCURO_POLICY_PATH` first, then your personal
policy directory, then `/etc/scuro/policies`.

To start from a preset instead, `scuro policy new NAME -network PRESET -o FILE` writes one.
`-allow-read HOST:PORT` and `-allow-full HOST:PORT` add named hosts, read only or with full access:

| Preset | The VM can |
|---|---|
| `none` | Reach nothing |
| `web-read` | Send eligible read-only requests to public websites. URLs and headers can still carry data. |
| `web-full` | Full Internet: use any public website and Git over SSH. The VM can send data to any site. |
| `debian` | Download from the Debian software sources, read-only |

See [policy](policy.md).

## Install settings

Settings go in front of the install command. The installer keeps them for later runs, so
give each one only when you change it:

| Setting | What it does |
|---|---|
| `SCURO_CPU_KERNEL_BUNDLE=/path/scuro-kernel-cpu.tar` | Install this signed CPU kernel instead of building one (used once) |
| `SCURO_GPU_KERNEL_BUNDLE=/path/scuro-kernel-gpu.tar` | Also install this signed GPU kernel (used once) |
| `SCURO_ALLOW_INTERNAL=10.1.2.0/24` | Let VMs reach this private network (later: `scuro firewall`) |
| `SCURO_ALLOW_HOST_PORTS=8080` | Let VMs reach this port on the host (later: `scuro firewall`) |
| `SCURO_PEERS=1` | Enable [peering](peers.md), or disable it with `SCURO_PEERS=0` (later: `sudo scuro peer enable` or `sudo scuro peer disable`) |
| `SCURO_PROBE_HOST=NAME` | Choose the host the router checks on port 443. Defaults to `deb.debian.org` (used once) |
| `SCURO_PROBES=none` | Skip external connection checks (used once) |

The installer tests TCP connections to `1.1.1.1:443` as a VM user (which must
be blocked), to `SCURO_PROBE_HOST` as the router and to Cloudflare's IPv6
resolver (`[2606:4700:4700::1111]:443`) as the host. It always checks that the
router cannot reach port 22 on this host. The installer validates both settings
before making changes, including when you run it with `--check`.

To authorize another host user, run `sudo scuro user add NAME`.
`sudo scuro user rm NAME` denies that user new connections to Scuro. It does not stop the
user's VMs or remove their vaults and disks: root can stop the VMs, and `scuro report` run as
root lists what remains. `scuro user ls` lists who may connect.

An update restarts Scuro services, so stop running VMs with `scuro stop NAME` first. The
installer refuses to continue while VMs run. `--force` stops them. The installer keeps saved VMs and vaults.

## When installation stops

The installer prints the reason and the last lines of the log. Fix it and run the same
command again from the same directory. `scuro doctor` lists every check with a remedy, in three groups: Required, Image builds and Optional features. Its last line shows if VMs can run on this host.

| Where it stopped | What to do |
| --- | --- |
| Host checks | Install the tools named in the output. If `/dev/kvm` is missing, enable CPU virtualization in the firmware, or nested virtualization on the outer host. |
| Build | Read `build/install.log` in the checkout. |
| Guest kernel | Read `build/kernel.log`. The build needs about 15 GiB free and a working internet connection to kernel.org. |
| Kernel or release verification | Check the download checksum and the publisher keys. `scuro kernel ls -details` shows the selected kernel. [Publisher keys](kernel.md#install-a-signed-release) |
| Services | Read the service messages the installer prints, or `sudo journalctl -u scuro -u scuro-helper -u scuro-firewall -n 50 --no-pager`. |
| Debian image | Read `build/image.log`. The build downloads from `deb.debian.org`. |
| Verify | Run `scuro doctor` as the user who will run VMs. |

If the Debian machine stops during its first start, `scuro logs Debian` shows the last
message. [Debian first boot and recovery](debian.md)

## Uninstall

Stop your VMs with `scuro stop NAME`. If Scuro has a GPU, return it to the host with
`scuro gpu give`. Then run the uninstaller as your regular user:

```sh
scuro uninstall -check
scuro uninstall
```

It stops the services, removes the firewall table, the programs, the units, the
`scuro ssh -setup` lines in `~/.ssh/config` and the other files the installer
added, and asks before it changes anything. `-check` lists the changes it plans
to make. The installer keeps the uninstaller in `/usr/local/libexec/scuro`, so the
source directory is not needed; `sh packaging/uninstall.sh` from a source directory or
release archive does the same. The uninstaller refuses if a VM
is running, a GPU is assigned or reserved for VMs, or Scuro is installed
through a package manager. Your VMs, images, vaults,
policies and signing keys stay, so running the installer again brings them
back.

**To delete saved data**, preview the list with `scuro uninstall -check -purge`.
Run `scuro uninstall -purge` in a terminal and type `delete` to confirm removal of
the Scuro data, your configuration and build directories (`~/.config/scuro`,
`~/.local/state/scuro` and `~/scuro-kernel`), and the service user.
[Back up personal projects](projects.md#move-or-back-up-a-project) outside
`~/.config/scuro` before a purge. The purge lists other users' directories but leaves them in place.
A removal that keeps the data leaves the uninstaller in `/usr/local/libexec/scuro/packaging`.
Run `sh /usr/local/libexec/scuro/packaging/uninstall.sh --purge` later to delete the data.
A custom kernel build directory set by `SCURO_KERNEL_DIR` stays. Back up the
vaults you want to keep. [Storage](storage.md)

For a package install, use its package manager, as below.

### Remove a package

Stop the VMs and release any GPU handoffs and reservations. Use the package
manager for your host.

| Host | Command |
|---|---|
| Debian or Ubuntu | `sudo apt remove scuro` |
| Fedora | `sudo dnf remove scuro` |
| Arch Linux | `sudo pacman -R scuro` |

These commands remove the installed package and keep the saved data.
On Debian and Ubuntu, `sudo apt purge scuro` also deletes the data in `/etc/scuro`,
`/var/lib/scuro`, `/var/lib/scuro-daemon` and `/var/log/scuro`, and the `scuro` user.
It does not delete a directory that is a symbolic link or that contains a mounted vault or
disk, and prints a message about it. If it cannot read the mounts of the host, it deletes
nothing. If some data remains, the purge fails, and the `scuro` user, its group and the package
entry remain too. Correct the problem in the message, then run `sudo dpkg --purge scuro`
again. On Fedora and Arch Linux, delete those directories yourself after the removal.
When Scuro was installed from source or from the archive after the removal, the purge
keeps the data for that install and clears only the package's entry.
Each user's `~/.config/scuro`, `~/.local/state/scuro` and `~/scuro-kernel` stay on every
host. A purge on Debian lists them. Back up the vaults you want to keep first.
For a source or standalone install, use the uninstaller above.

### Switch installers

Use the same installer for updates. For a source install, stop your VMs and run this in the
Scuro directory. Set `release` to the tag of the new [release](https://github.com/frizzoot/Scuro/releases):

```sh
release='REPLACE_WITH_RELEASE_TAG' &&
git fetch --depth 1 origin tag "$release" &&
git checkout "$release" &&
sh packaging/install.sh
```

Source installs use `/usr/local` and write
units to `/etc/systemd/system`. Those units take precedence over the package's
units, so remove the old programs and units when switching.

- **Package to source.** Stop your VMs, remove the Scuro package with the command in
  [Remove a package](#remove-a-package), then follow the
  [source installer steps](#quick-start-from-source). On Debian and Ubuntu, do not use
  `apt purge` before the new install is done, because it deletes the data. After that, a purge
  is safe. You can reuse the verified CPU kernel already selected on the host.
- **Source to package.** Stop your VMs and return any temporary GPU handoffs.
  Run `scuro uninstall`. It keeps your data.
  Then install the package. Service drop-ins in
  `/etc/systemd/system/scuro*.service.d` stay and apply to the package's units,
  so review any `ExecStart` overrides against the package paths.

Keep `/etc/scuro`, `/var/lib/scuro`, and `/var/lib/scuro-daemon` for either switch.

## Where to go next

| Task | Guide |
|---|---|
| Group VMs and control which of them may reach each other | [Projects](projects.md) |
| Control what a VM may reach | [Policy](policy.md) |
| Keep an API key out of a VM | [Secrets](secrets.md) |
| Keep data between runs | [Storage](storage.md) |
| Give a VM a GPU | [GPUs](gpu.md) |
| Try the optional images (base, workbench) | [Optional images](images.md#optional-images) |
| Build a custom image, or import a VM or container | [Images](images.md), [Importing](import.md) |
| Let an AI agent use Scuro | [AI agents](agents.md) |

## Other systems

**Fedora and Arch** run VMs the same way. On Arch, reboot after a kernel update before
installing, or `modprobe` and `nft` fail. On Fedora, SELinux can stop a service. If a service
does not start, run `sudo ausearch -m avc`.

**Not supported as a host:** Alpine and other non-systemd systems, NixOS, 32-bit ARM.

## ARM computers

Scuro runs CPU VMs on 64-bit ARM Linux. This is new and experimental. The tested computer is a Raspberry Pi 5
with Ubuntu 24.04 or the 64-bit Raspberry Pi OS (Debian 13).

Prepare the computer as below. Then choose one of these:

- On Debian, Ubuntu or Raspberry Pi OS, [install the package](#quick-start-from-a-package) whose name ends in
  `_arm64.deb`.
- On another system, [install the archive](#quick-start-from-the-archive) `scuro-cpu-arm64.tar.gz`. It is not tested
  there.
- [Install from source](#quick-start-from-source) to sign the kernel and the image with your own keys.

If the computer has Scuro from source, read [Switch installers](#switch-installers) first.

**Before the install**

1. The package installs its tools itself. For the archive or the source, install `qemu-system-arm` instead of
   `qemu-system-x86` on Ubuntu or Debian, `qemu-system-aarch64-core` instead of `qemu-system-x86-core` on Fedora,
   and `qemu-system-aarch64` instead of `qemu-system-x86` on Arch. Scuro needs QEMU 7.1 or newer. The other tools
   have the same names.
2. Raspberry Pi OS starts with the memory limits of the kernel off. Scuro cannot limit a VM without them. Add
   `cgroup_enable=memory` to the end of the only line in `/boot/firmware/cmdline.txt`, then reboot.
   The package and the installer stop with a message when this is missing.
   Its directory `/tmp` is in memory, so save vault backups in another directory.
3. Keep `/var/lib/scuro` and the build directory on an SSD. An SD card is slow, and the writes of a vault wear it out.
   If the system is on an SD card and the SSD is mounted at `/mnt/ssd`, run this once, before the install:

   ```sh
   sudo mkdir -p /mnt/ssd/scuro /var/lib/scuro &&
   echo '/mnt/ssd/scuro /var/lib/scuro none bind,x-systemd.requires-mounts-for=/mnt/ssd 0 0' | sudo tee -a /etc/fstab &&
   sudo systemctl daemon-reload &&
   sudo mount /var/lib/scuro
   ```

   The SSD must have a Linux file system such as ext4, and `/etc/fstab` must mount it at each start. For an install
   from source, `SCURO_KERNEL_DIR=/mnt/ssd/scuro-kernel sh packaging/install.sh` also compiles the kernel there.
   A purge never deletes data through a mount. Before you purge Scuro, run `sudo umount /var/lib/scuro`. Then delete
   `/mnt/ssd/scuro` and its line in `/etc/fstab` yourself.

An install from source compiles the guest kernel on the ARM computer. On a Raspberry Pi 5 with an SSD, it takes
about 10 minutes in all. The first start of a Debian VM takes about 25 seconds until SSH answers, and later starts take 5.

**What is different on ARM**

- GPU VMs and imported disk images do not work. Scuro Desktop has no ARM version. Use the command line or
  `scuro dashboard`.
- An image, a kernel or a vault backup works only on the architecture that made it. Scuro refuses one from the other architecture
  before it changes anything. To run ARM programs on an x86-64 computer, build an image
  [with programs for ARM](images.md#programs-for-arm-on-an-x86-64-computer) there.
- A Raspberry Pi has no TPM chip, so [stored secrets](secrets.md) are not encrypted on its disk. Only root and the
  Scuro service can read the file. The virtual TPM of each VM works, so vaults are encrypted.
- The log of each VM has one line about a TPM error 256 at the start. You can ignore it. On ARM, no
  firmware starts the virtual TPM, so the guest kernel starts it.
- Encrypted disks need a processor with AES instructions to be fast. The Raspberry Pi 5 has them, and the Raspberry
  Pi 4 does not.

## Windows with WSL2

Scuro runs CPU VMs in WSL2. WSL2 is itself a VM, so Scuro's VMs run nested inside it. This is experimental. It was
checked on one Windows 11 computer with Ubuntu 26.04 in WSL2: an install from source with a local kernel and image
build, network rules, vault backup and restore, an upgrade of an encrypted vault, `wsl --shutdown` with a running VM,
and sleep. Before installing, set up WSL once:

1. **The current WSL kernel.** In Windows, run `wsl --update`. The older 5.15 kernel has
   no `vhost_vsock`.
2. **Nested virtualization**, which gives WSL a `/dev/kvm`. It needs Windows 11 (Windows 10
   does not pass it to WSL) and Intel VT-x or AMD-V turned on in the firmware. It is on by
   default; if `%UserProfile%\.wslconfig` turns it off, set it back:

   ```ini
   [wsl2]
   nestedVirtualization=true
   ```

   Inside WSL, `ls /dev/kvm` confirms it.
3. **systemd.** Inside the WSL distribution, add this to `/etc/wsl.conf`, so Scuro's services can run:

   ```ini
   [boot]
   systemd=true
   ```

4. **No automatic stop.** By default, WSL stops a distribution 15 seconds after its last terminal or command ends, even
   when Scuro runs in it. Your VMs then stop like computers that lose their power. To keep them running, add this to
   `%UserProfile%\.wslconfig`. It applies to all distributions, and WSL then uses memory until you run
   `wsl --shutdown`:

   ```ini
   [general]
   instanceIdleTimeout=-1
   ```

   Without this setting, keep a terminal of the distribution open while VMs run.
5. **Restart WSL** from Windows with `wsl --shutdown`, then open the distribution again.

Then follow the steps above. `scuro doctor` recognizes WSL2 and says which of these is missing.

Only one distribution can run Scuro at a time, because all WSL2 distributions share one kernel. If the Scuro service
does not start and its log says `address already in use`, close Scuro Desktop and list the running distributions in
PowerShell with `wsl --list --running`. Stop the other one with `wsl --terminate NAME`, then run
`sudo systemctl restart scuro`. If an install stopped with this error, run the installer again instead.

Stop your VMs with `scuro stop NAME` before you run `wsl --shutdown`, restart Windows or update WSL. If you skip this, the
saved VMs and their vaults stay, but a program can lose what it did not write to the disk yet.

What does not work in WSL2: GPU passthrough (WSL2 has no IOMMU, and its GPU cannot be
handed to a nested VM) and host TPM sealing (WSL2 exposes no TPM). A virtual TPM for the
VMs works.
