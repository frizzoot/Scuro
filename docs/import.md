# Importing VMs and containers

Import a supported VM disk or container archive to use an existing environment in Scuro. Scuro signs the imported image. The VM uses the same host isolation as other Scuro VMs. Guest protections depend on the imported profile.

| You have | Command | What you get |
|---|---|---|
| A VM disk (qcow2, vmdk, vhdx, vdi, raw), a libvirt VM or a QEMU command line | `scuro import` | The guest keeps its own kernel and OS. Isolation and limits come from the host. |
| A saved container image (Docker or Podman) | `scuro import-oci` | A native Scuro image with the application, guest agent, and guest kernel. Native guest features depend on the policy and host configuration. |
| An imported Linux VM that needs network access or guest agent features | `scuro agent install` | The Scuro agent added to the guest as an ordinary service. |
| A Compose file, a Dockerfile, a Dev Container or a Kubernetes manifest | Build and save each image, then `scuro import-oci` | One VM for each service. Scuro does not read these files. See [Files that Scuro does not import](#files-that-scuro-does-not-import). |
| A Firecracker, bubblewrap or other sandbox setup | Depends on what it starts | See [Bring an existing sandbox](#bring-an-existing-sandbox). |

For VM disk imports, Scuro sets CPU time, memory, and output file limits
before it starts the disk converter. It requires no separate `prlimit` command.

## Import a container image

```
docker save python:3.12-slim -o python.tar      # or: podman save ...
scuro import-oci python.tar -name py
scuro policy show py
scuro create -start -from py Python
```

`scuro import-oci` builds a signed [native workload](architecture.md#guest-profiles) image.
The root filesystem is verified and read-only. `scuro-agent` runs as PID 1 and starts the
application as an unprivileged user. Container root maps to `1000:1000`. The VM's policy
controls network access.

Nothing from the container runs on your host during the import. The image must have an
entrypoint or command: this example starts Python's default command, and importing does not add your own application.

What you need:

- A Docker save or OCI layout archive with one platform: `linux/amd64`, or `linux/arm64` on an ARM host. Registry pulls, multi-platform images and
  zstd-compressed layers are not supported.
- The installed guest agent, which comes with Scuro and sits next to the `scuro` program. In a Scuro source or release
  directory (or with `-root DIR`) the importer builds a matching agent there instead. Without either, the import builds
  in `~/.local/state/scuro`. `mkfs.erofs` 1.7 or newer, `veritysetup` and `sudo` for installing.
- A verified signed CPU kernel selection ([installation](kernel.md#install-a-signed-release)), or an explicit custom kernel with `-kernel FILE` or `SCURO_KERNEL`.

### Prepare a signing key on a package install

To install an imported image, Scuro needs a private signing key, and the host
must trust the matching public key for the name of the image. Root gives this trust. Check the exact name
you pass to `-name` with `scuro image key-status -name demo-web`, substituting your
image name for `demo-web`. If you have no pair, run `scuro image keygen`. Review
`scuro image trust-local -scope demo-web -dry-run` before granting host-wide trust.
See [Trust your local signing key](images.md#trust-your-local-signing-key).

Scuro checks this trust before the installed importer unpacks the image.
With `-no-install`, Scuro can build and sign the image without enrolling the key.

### What the importer does

1. Reads the image's manifest and settings and checks the name and sizes.
2. Unpacks the layers into a private directory. Paths cannot escape it, symlinks are not followed on writes, device files
   are skipped, and setuid and setgid bits are removed.
3. Turns the container's entrypoint, command, environment, working directory and user into the VM's workload. A
   container that runs as root becomes user `1000:1000`, with a warning. The guest agent itself stays root-owned.
4. Shows you the command, user and any warnings, and asks before it signs (`-y` skips the question).
5. Builds, signs and installs the image, then writes a starting policy.

These checks do not show that the application starts. Scuro does not check libraries, interpreters or
the configuration of the application.

### Policies and re-imports

A new import gets a starting policy with **no network access**, saved as `~/.config/scuro/policies/NAME.json`. Read it
before you run the image.

Importing again keeps your existing policy, including any network access you granted, and tells you to review it. Use
`-replace-policy` to replace it with a new policy without network access. `-no-policy` installs the image and writes no
policy. `-no-install` only builds the files in `build/images/NAME/`. It does not change installed images and policies.

### Directories the application can write to

The root filesystem is read-only. Name the directories the application needs to write:

```sh
scuro import-oci database.tar -name database -scratch 2048 \
  -writable /var/lib/my-database -writable /app/cache
```

Each one must already exist in the image. At boot its contents are copied onto the encrypted scratch disk and mounted
there, so the application can write. These directories are **temporary**: the original contents return each boot. They
are not a persistent volume (see [storage](storage.md) for those). The policy must give the VM a scratch disk. Make it large
enough for the original contents and for what the application writes.

### Things to know

- **Trust.** Your signature tells Scuro to trust this image. Scuro compares the layers with their digests. This finds
  damage, but not malicious content. Keep the config digest the importer prints.
- **Files.** UIDs, GIDs and ordinary file modes are kept. Root maps to `1000:1000`, so files only root can read
  stay unreadable. Device files, setuid bits and file capabilities are not imported.
- **Network.** The VM has no network card. Programs that use `HTTP_PROXY` or a similar variable connect through a local proxy.
  The policy router applies the policy's egress rules. Programs that open raw sockets need changes.
  The imported VM uses Scuro networking.
- **Scratch formatting.** The guest uses the image's `mkfs.ext4` if it has one, otherwise a built-in formatter.

### Flags

| Flag | Meaning |
|---|---|
| `-name NAME` | Image and VM name (default: from the tag). 1 to 63 lowercase letters, digits or hyphens, starting with a letter. |
| `-key FILE` | Use this private key to sign the image |
| `-kernel FILE` | Guest kernel (default `$SCURO_KERNEL`, else the verified signed CPU release) |
| `-vcpus N`, `-memory MIB` | Sizes in a new policy (default 2 and 1024). An existing policy keeps its sizes. |
| `-scratch MIB` | Scratch disk size in a new policy (default 1024, or 0 to disable scratch) |
| `-writable DIR` | A directory the application may write to (repeat, up to 16) |
| `-root DIR` | Build in this Scuro source or release directory (default: the one you are in, else the installed programs) |
| `-no-install` | Build the image files without installation or a policy |
| `-no-policy` | Install without writing a policy |
| `-replace-policy` | Replace the existing policy with a fresh no-network one |
| `-y` | Do not ask before signing (an existing policy is still kept) |

## Files that Scuro does not import

Scuro imports one saved container image, or one VM disk, at a time. The importer does not run hooks or read
environment files from Compose projects or Kubernetes manifests. It identifies supported file types
and suggests the next step. After import, group the resulting VM policies in a [Scuro project](projects.md).

### Compose projects and Kubernetes manifests

Save the image of each service to a file, and import each file as its own VM:

```
docker save local/catalog:v1 -o catalog.tar
scuro import-oci catalog.tar -name web
```

Then move each setting by hand. The table shows where each one goes.

| Setting in the project | In Scuro |
|---|---|
| `image`, `command`, `entrypoint`, `user`, `working_dir` | Kept from the saved image. A command that only the project file sets is not in the image: change the image. A root user becomes `1000:1000` |
| `environment` in the image | Kept in the image. Values from `env_file` or project secrets are not. Use [secrets](secrets.md) for API keys |
| A read-only bind mount (`./config:/app/config:ro`) | Put the files in the image, or in a signed read-only [volume](storage.md#read-only-volumes) at `/data` or `/models`. A VM never sees a live host directory |
| A named volume for data (a database) | A [vault](storage.md#vaults) at `/vault`. `-writable` directories are temporary: their first contents return at each start. Test a restart before moving data |
| `ports`, `forwardPorts`, `EXPOSE` | A `listen` rule with `"from": ["host"]` in the policy, then `scuro forward NAME PORT` (on loopback). Check the port with `scuro forward check NAME PORT` |
| `depends_on`, `links`, service names | A `routes` entry in the caller's policy and a `listen` entry in the other VM's policy. See [how VMs reach each other](policy.md#how-vms-reach-each-other) |
| `healthcheck`, `postCreateCommand`, setup hooks | Not run. Start services and check readiness inside the image |

### Dockerfiles

Build the image first, save it, then import it: `docker build -t NAME .`, `docker save NAME -o NAME.tar`,
`scuro import-oci NAME.tar`.

### Dev Containers

Scuro imports the image of a Dev Container, not its settings. Save the image and import it. Then move
`forwardPorts` into a `listen` rule and a forward, and run setup commands inside the image build.

### Bring an existing sandbox

A Firecracker, Cloud Hypervisor or QEMU VM with a disk file imports with `scuro import`. A VM that starts a kernel
directly, without a boot loader on its disk, is refused. A bubblewrap or other namespace sandbox runs programs from
the host, so there is no image to import: put the program in a container image and use `scuro import-oci`. Bind
mounts become signed read-only volumes, a vault or `scuro cp`, as in the table above. Network rules become a
policy: Scuro allows TCP only, so UDP and QUIC are refused.

## Import a VM

```sh
scuro import ~/vms/old-server.qcow2
scuro import -libvirt web.xml            # virsh dumpxml web > web.xml
scuro import -qemu-file run-web.sh       # the QEMU command you used (or -qemu 'qemu-system-x86_64 ...')
```

Scuro shows what it found, lists everything that it cannot import (network cards, host devices, CD-ROMs, extra disks, a
TPM, shared directories), and asks before it signs, because your signature tells Scuro to trust the disk. It installs the disk
as a signed image, and writes a policy that accepts only this disk, by its SHA-256 checksum. The original file does not change.

```sh
scuro create -start -hostname old-server -from old-server "Old Server"
scuro logs old-server      # what the guest has printed
scuro console old-server   # its login prompt, like a QEMU window
scuro stop old-server      # presses the power button
```

Raw disks need nothing more. qcow2, vmdk, vhdx and vdi are converted with `qemu-img`, and UEFI guests need OVMF
(`scuro doctor` says what is missing). A disk that points at another file, such as a qcow2 with a backing file or an
external data file, is refused: flatten it first with `qemu-img convert -O qcow2 SOURCE flat.qcow2`. So is an encrypted
disk and a disk with a feature that Scuro does not know. The check reads the report that `qemu-img info` gives for the
disk and accepts only fields it knows.

`qemu-img` also runs with limits, so that a disk cannot make it read other files. Where the kernel has Landlock (Linux 5.13
and later), the tool can open only the disk, the raw copy it writes and its own program files. Landlock ABI 4 (Linux 6.7
and later) also stops it from opening TCP connections. On an older kernel, `scuro import` warns that only the access to
files is limited. Without Landlock, it warns and runs `qemu-img` without these limits. For a disk that is not raw,
the command asks before `qemu-img` reads it, and asks again before signing.

| Flag | Meaning |
|---|---|
| `-name NAME` | Image and VM name (default: the source's name) |
| `-key FILE` | Use this private key to sign the disk image |
| `-vcpus N`, `-memory MIB` | Sizes (default: from the source, else 2 and 2048) |
| `-firmware bios\|uefi` | How the guest boots (default: from the source, else bios) |
| `-bus virtio\|sata\|nvme` | How the guest sees its disk (default: from the source, else virtio) |
| `-format F` | Disk format, when the source does not say |
| `-gpu ADDR` | Assign a GPU. Repeat for each PCI function. See [GPU](#gpu). |
| `-policy-out FILE`, `-no-policy` | Where the policy goes (default `~/.config/scuro/policies/NAME.json`) |
| `-stage DIR` | Where a converted copy of a non-raw disk goes (next to the source by default, with mode 0600) |
| `-y` | Do not ask for confirmation |

### What the source description supplies

| Source | What is used |
|---|---|
| libvirt XML | Name, current memory (`currentMemory`), current CPU count (`vcpu current`), UEFI, and the boot disk with its format and bus |
| QEMU command line | `-name`, `-m`, `-smp`, the boot `-drive` or `-hda` (not a CD-ROM) with its format and bus, and UEFI settings |

The boot disk is the disk with the lowest boot order (`<boot order>` in libvirt, `bootindex` in QEMU), or the
only disk. A description with several disks and no boot order is refused: name the boot disk file after the
other arguments, for example `scuro import -libvirt vm.xml /var/lib/libvirt/images/system.qcow2`. A named disk
that the description lists keeps the format and bus of its entry. A named disk that the description does not
list has no known bus: the import uses `-bus`, or virtio. Every other disk is named in a warning as not imported.
Import a data disk separately, or copy its data into a vault.

A relative disk path in a description file (`-libvirt` or `-qemu-file`) is relative to the directory of that file,
because a copied launch script does not record where it ran. The import never takes a file of the same name from
another directory instead. If the disk is not at the path in the description, the import stops and shows this path and
the reason. To import another file, name it after the other arguments. A path in a
command line typed with `-qemu` is relative to the current directory. The confirmation shows the absolute path. The
disk must be a regular file: a block device or a named pipe is refused before anything reads it.

A libvirt VM can have a maximum of memory and vCPUs that is higher than its current sizes. The import uses the current
sizes, and a warning shows the maximum. Use `-memory` and `-vcpus` to choose other sizes.

The command line is split into words but never run: `$HOME` and `$(cmd)` stay as written. A VM that boots a kernel
directly (`-kernel`) is refused, because Scuro boots imported VMs from their disk.

### The console

`scuro console NAME` connects your terminal to the guest's serial port. Press Enter for the login prompt. Leave with
**Ctrl-]** then **q**. You can also press **Enter** and type `~~.` (two tildes and a period). Both work on the host itself
and over SSH. With only one tilde, `~.` leaves the console on the host itself, but over SSH it ends your SSH session.
Closing the terminal window also works. The guest keeps running.

- Most cloud images and installers print to the serial console. If the console shows nothing, the guest possibly writes
  only to a screen. Then add `console=ttyS0` to its boot loader.
- Escape sequences that act on your terminal (clipboard writes, title changes) are removed. `-raw` turns that off.
- Only the VM's owner and root can attach, one terminal at a time. Output is also kept for `scuro logs`.
- Ubuntu and Fedora cloud images have no password and expect a cloud-init disk. Set a password on a copy first
  (`virt-customize -a FILE --root-password password:PW`), or use an image that allows login, such as Debian's
  "nocloud" image. Older builds let root log in without a password. Newer ones ask for a root password on the console at
  their first start. Type one, because an empty answer can leave the VM without a login.
- To get the question again, stop the VM, delete its disk with `scuro disk rm NAME` and start it. **This deletes
  everything that was changed or saved in the VM since the import**, and Scuro cannot bring it back. The imported
  image stays. Do it only with a new VM, or after you copied out what you need.

### The VM's own disk

The imported disk is a read-only template. The first time the VM starts, it gets its **own copy**. The copy uses only the
space of its data, so an empty disk of 100 GiB needs almost no space. The guest writes to the copy, and the copy is kept between runs, so installed
packages and data stay.

| Policy `boot.disk` | Behavior |
|---|---|
| left out | The copy is kept until you delete it. |
| `"ephemeral"` | A fresh copy every run, deleted when the VM stops. |

```sh
scuro disk ls            # each VM's own disk: size, image, kept or not, owner
scuro disk rm NAME       # delete one and all changes in it; the next start copies the image again
```

`scuro disk ls -json` gives the `id` of each disk. `scuro disk rm -id ID NAME` deletes the disk only if it still has
that ID, so a new disk with the same name stays.

The installed template belongs to root and has mode 0600, because it holds everything the guest had on disk. Commands
that must read it (`scuro image sign` and `scuro agent` for an imported disk) ask for the sudo password.

A disk whose record (`disk.json`) cannot be read is listed as `Record unreadable` for root, and for the
user that the disk's owner file names. The helper writes that file before anything else of the disk and
deletes it after the record, so the owner still sees a disk that is only partly deleted. Other users get the
answer that there is no disk, as for each disk of another user.
`scuro rm`, `scuro try` and `scuro report` show an unreadable disk as unknown, with no size and no delete or
reuse command. Its data may still be on the host. Before you delete it by hand, look for the reason in the journal:
`sudo journalctl -u scuro-helper`.

A disk belongs to the user who first started the VM. Scuro never replaces a kept disk by itself: if the policy or image
no longer fits it, the VM does not start. To start with a new copy of the image, delete the disk with `scuro disk rm`.

### What an imported guest gets

There is no network card, so a guest without the Scuro agent has no network at all.

| Gets | Does not get |
|---|---|
| KVM isolation, QEMU sandbox, limits, a per-VM user | Network, egress rules, VM-to-VM routes |
| Signed disk, rollback protection, owners | `scuro ssh`, `scuro cp`, `scuro forward` |
| Its own disk. UEFI or BIOS. virtio, SATA, or NVMe. | Scratch disk, vault, signed volumes |
| Serial console, logs, pause and resume | Measured boot and `scuro attest` |
| Clean stop through the power button | Health in `ps` (shown as `-`), secure channel |
| GPU passthrough with the guest's own driver | The memory wipe |
| A virtual TPM, if the policy asks for one | |

A guest that ignores the power button is turned off after the stop timeout (`scuro stop -t SECONDS`). A reboot inside
the guest stops the VM. The host resets a GPU between boots. Run `scuro start NAME` to start the VM again.

Imported disks are trusted by the hash of the whole disk, not by a verified boot chain (tier `fullvm`). A policy that
requires a `native` image will never start one. `image.disk_verify: "off_insecure"` skips the hash check for one VM, and
the host warns when it does.

Scuro refuses to start an imported disk when the policy asks for something the guest cannot give: a scratch disk,
vault or volumes (the guest agent sets those up), credential swap, a required secure channel or end-to-end encryption without
the guest agent, or a GPU without `gpu.vram_wipe: "off_insecure"`. Egress, route and listen rules are accepted so the same
policy keeps working after you add the guest agent.

### GPU

The Scuro agent wipes GPU memory when a VM ends. An imported guest has no agent, so its data stays on the card, and
the policy must allow this: `scuro import -gpu 0000:01:00.0 -gpu 0000:01:00.1` writes
`"vram_wipe": "off_insecure"`. The host still resets the card and marks it as holding a VM's data, so the next Scuro VM
that gets it wipes it first. The guest needs its own GPU driver, and the card must be a [supported GPU](gpu.md#supported-gpus).

## Add the guest agent to an imported VM

With the Scuro agent installed as a service, an imported guest gets everything that needs the host to talk to it:

| With the guest agent | Without |
|---|---|
| Network through the policy router under policy (HTTP proxy `127.0.0.1:3128`, SOCKS5 `127.0.0.1:1080`) | No network at all |
| Secure channel and end-to-end encryption between VMs | Not available |
| `scuro ssh`, `scuro cp`, `scuro forward`, `NAME.scuro` routes | Not available |
| Health in `ps` and the dashboard | `-` |
| Clean stop through the guest agent | Scuro sends the ACPI power button event. It forces power off on timeout or with `-force`. |

It does **not** add what depends on controlling the whole machine: verified root, encrypted scratch, vault, measured
boot, the memory wipe or workload hardening. The imported system controls the machine, and its root user can read the keys
of the guest agent. So trust an imported VM less than a Scuro image, and give it only the access that it needs.

### Install it

**Experimental.** Use this method only for a disk you trust. The host kernel mounts
the file system of a disk copy. Scuro reads the partition table in user space and
mounts one supported partition at a time, read-only first.

On the host, for an imported image, run this command.

```sh
scuro agent install NAME
```

`agent install` copies the image's disk, adds the guest agent to the copy and installs the result as a new release of the
image, signed with your key. Your original disk is untouched. It asks before signing, updates the disk hash in
`~/.config/scuro/policies/NAME.json`, and uses sudo only for the mount and the install. `scuro agent remove NAME`
goes back to an image without the guest agent. If the installation fails, correct the error and try again. Do not delete the
disk of the VM before the installation is successful.

After a successful install, a new VM made with `scuro create -from NAME` uses the updated image.
A saved VM keeps its own policy with the old disk hash. If it ran before, it also keeps its own copy of
the old disk. Copy the files that you need out of the VM, check them, and stop the VM. The next block
deletes the disk of the VM with all its data. Then it gives the VM the new policy and starts it:

```sh
scuro disk rm NAME &&
scuro policy apply NAME ~/.config/scuro/policies/NAME.json &&
scuro start NAME
```

For unattended removal, `scuro disk rm -y NAME` skips confirmation.

Allow space for a second disk copy (`-stage DIR`, default `/var/tmp`). Install `losetup`,
`mount` and `blkid`. The Linux root must be a plain ext4, XFS or Btrfs partition.
Scuro skips other layouts. This method does not support Windows disks.
Use `-init` if Scuro finds the wrong init system. With an image name, the command
does not accept `-dry-run` and `-config`.

For any other Linux system, run the installer inside the VM:

```sh
scp bin/scuro-agent USER@VM:
ssh USER@VM ./scuro-agent install
```

or on the host against the VM's disk mounted somewhere (needs root):

```sh
scuro agent install -root /mnt/vm
```

For installation inside the guest or with `-root DIR`, add `-dry-run` to preview the
files or `-config FILE` to supply a configuration. Use `-init systemd|openrc|runit|sysv|none`
if Scuro finds the wrong init system. Run `scuro agent status -root DIR` to see what is installed.

### What it changes

It only creates files and does not change existing ones. If one of the files already exists and is not from Scuro, the
installation stops.
Run it again to upgrade the guest agent. An upgrade that fails leaves the earlier install in place. One that succeeds
removes the files that are no longer needed and keeps `agent.conf` unless `-config` gives a new one.

| File | Purpose |
|---|---|
| `/opt/scuro/scuro-agent`, `/opt/scuro/install.json` | The guest agent, and the list `remove` uses |
| A service file for your init system | systemd (hardened), OpenRC, runit or SysV |
| `/etc/modules-load.d/scuro.conf` | Loads the QEMU and vsock modules (systemd, OpenRC) |
| `/etc/scuro/agent.conf` | Only with `-config FILE` |

The installer refuses when the guest agent is built for a different CPU, and on NixOS (add the service in its
configuration). With SELinux on, a live install runs `restorecon` and an offline install relabels on first boot. The
agent is a static program, so musl systems such as Alpine work as well as glibc ones. Linux guests only (amd64, arm64).

### How the guest agent gets its settings

On a Scuro image the host puts settings on the kernel command line. An imported VM boots its own kernel, so the guest agent
looks in this order and uses the first place that has any `scuro.*` setting:

1. QEMU `fw_cfg` entry `opt/scuro/agent` (needs the guest's `qemu_fw_cfg` module)
2. `/etc/scuro/agent.conf`
3. `/proc/cmdline`

If it finds none, the VM was not started by Scuro, so the guest agent does nothing and the same disk still boots elsewhere.

## Limits

- Linux x86-64 hosts. An ARM host can import containers, but no VM disks. The guest can be any OS that boots with SeaBIOS or OVMF. Secure Boot is off, because it needs
  SMM, which the minimal machine does not have.
- One disk per imported VM: the boot disk. A warning names each other disk, and Scuro does not import it.
- The VM's disk is a plain file in `/var/lib/scuro/disks/NAME/`. It is not encrypted by Scuro and not backed up. Use
  disk encryption inside the guest if the host disk is not trusted.
- Windows guests need virtio drivers (or `-bus sata`) and have no guest agent. Scuro keeps UEFI variables with the disk. Virtual TPM state does not persist.
- Imported guests are less trusted than Scuro images. Nothing measures how they booted.
