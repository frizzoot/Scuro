# Scuro

**A lightweight, security-focused microVM engine for Linux.**

Scuro brings virtual machine management, network isolation, encrypted storage and access control together in a single system.

Each VM has a policy that defines its resources, what it can access, and which protections
it requires.

Scuro includes a command-line interface (CLI) and a terminal dashboard.
[Scuro Desktop](https://github.com/frizzoot/Scuro-Desktop) is a graphical app for
Linux and Windows 11 with WSL2. It is a **separate, optional download** and requires
an existing Scuro installation. Use it to create VMs, open terminals, copy files,
and review network access. It can also manage Scuro on other Linux computers over SSH.

AI agents can inspect VMs through the Model Context Protocol (MCP) server.
If you allow it, they can start and use VMs with your saved policies.

![The terminal dashboard with four running VMs, their use of CPU and memory, and the protections of the selected VM](.github/dashboard.webp)

[Quick start](#quick-start) · [Scuro.io](https://scuro.io/)

## Ways to use Scuro

- **Keep a workspace between sessions.** A saved Debian VM keeps installed packages and
  project files in its encrypted vault. Create it once and log in with `scuro create -connect Debian`.
  To resume the saved workspace after you stop it, run `scuro start Debian`.
  [Create a Debian workspace](docs/debian.md)
- **Use a temporary environment.** Run a build, test, or file analysis in a separate VM.
  `scuro try -in task.sh -out result.txt debian -- bash task.sh` starts a new Debian VM,
  runs the task, copies `result.txt` to the host, and removes the VM and its vault.
  [Try one isolated task](docs/recipes.md#try-one-isolated-task)
- **Connect isolated environments.** The policy router allows a client VM to reach a
  service VM when the `routes` rule of the client and the `listen` rule of the service both allow it.
  Run `scuro info client` to see why a connection was denied. For external sites,
  `scuro net activity client` lists opened and refused connections while the VM runs.
  [Configure connections between VMs](docs/policy.md#how-vms-reach-each-other)
- **Group VMs in a project.** Run `scuro project create NAME`, then create its VMs with
  `scuro create -project NAME LABEL`, or add a saved VM with `scuro project add NAME VM`.
  Connect them with `scuro project connect NAME FROM TO PORT`. Each change checks that the policies allow
  exactly what the project lists. [Projects](docs/projects.md)
- **Use an existing environment.** Use `scuro import-oci` to build a VM image from a
  supported container archive. Use `scuro import` to install an existing VM disk as a
  signed Scuro image.
  [Import an image or disk](docs/import.md)

## What’s included

- **VM manager.** Manages running and saved KVM VMs. Each VM runs in a sandboxed QEMU
  process without a virtual network card or shared directories.
- **Policy router.** Checks guest connection requests against the VM’s policy and
  protects authenticated Scuro channels with post-quantum cryptography.
- **Secret manager.** Stores credentials on the host. The policy router can supply a
  credential to a specified HTTPS destination.
- **Vault manager.** Encrypted scratch storage lasts for one run. A vault keeps data across
  boots. The key of a vault can depend on the boot measurements of its VM. Post-quantum cryptography
  protects the backups.
- **Peer tunnel.** Connects VMs on paired hosts over SSH when both policies allow the
  connection. Peering is experimental.
- **Image and kernel manager.** Manages guest kernels and images with hybrid
  Ed25519 and ML-DSA-65 signatures. Scuro verifies native root and bootstrap images and checks
  release versions at startup.
- **GPU broker.** Assigns an NVIDIA GPU (GTX 16, RTX 20 or newer) to one VM. Scuro can wipe
  GPU memory on supported configurations.
- **Agent tools.** Includes JSON output, `scuro exec`, a portable skill, and an MCP server
  with read-only access by default.
- **Terminal dashboard.** Shows the host and its VMs. Use it to manage VMs and inspect their
  policies. Live View displays the resource use, blocked requests and log of one VM next to its terminal.

## Quick start

The packages of this alpha are for CPU-only Debian VMs on x86-64 Linux hosts, and on
[64-bit ARM](docs/getting-started.md#arm-computers) with Debian, Ubuntu or Raspberry Pi OS. Check the [host requirements](docs/getting-started.md#what-you-need)
before you install.

### Install a signed release

Choose a package for your distribution or use the standalone archive. Both include
the signed CPU kernel, the signed `debian` bootstrap image, and the `debian` policy. [Install a package](docs/getting-started.md#quick-start-from-a-package) ·
[Standalone archive](docs/getting-started.md#quick-start-from-the-archive) ·
[GitHub releases](https://github.com/frizzoot/Scuro/releases)

### Build from source

Run the source installer as your regular user. It uses `sudo` when it needs root access.
If tools are missing, it lists the packages to install.
[Source quick start](docs/getting-started.md#quick-start-from-source)

```sh
git clone --branch v0.1.0-alpha.4 --depth 1 https://github.com/frizzoot/Scuro.git &&
cd Scuro &&
sh packaging/install.sh
```

This installs the newest release. The `main` branch has the unfinished next version, and its
guides can describe changes that are not released. Read the
[guides of the release](https://github.com/frizzoot/Scuro/tree/v0.1.0-alpha.4/docs) instead.

### Start your first VM

After installation, with an SSH key in `~/.ssh`, create the Debian VM and log in. Run this
on the host.

```sh
scuro create -connect Debian
```

On first boot, the signed `debian` bootstrap image starts the guest agent. It downloads
and verifies Debian packages and installs a writable system in the VM’s encrypted vault.
This takes several minutes and requires access to the Debian package servers. The supplied
policy allows those downloads. Scuro shows the latest console message while you wait.
Type `exit` to disconnect. The VM keeps running, and the vault keeps your packages and files.

| Task | Host command | Result |
| --- | --- | --- |
| Start without logging in | `scuro create -start Server` | Creates a separate VM and returns to the host shell. |
| Connect again | `scuro ssh Debian` | Opens a new session on the running VM. |
| Stop after saving work | `scuro stop Debian` | Stops the VM. The vault stays. The scratch disk is cleared. |
| Return after a stop | `scuro start Debian && scuro ssh Debian` | Starts the same saved system, with its packages and files. |
| Reuse the settings | `scuro clone -start Debian Test` | Starts a separate VM with the same image and policy and new storage. Files in the first VM's vault stay there. |

In the dashboard (`scuro dashboard`), press `n` on Machines. The New VM form is already filled in.
Change any setting, then choose **Create and Connect**. [Try one isolated task](docs/recipes.md#try-one-isolated-task) ·
[When installation stops](docs/getting-started.md#when-installation-stops)

For a source or standalone install, preview removal with `scuro uninstall -check`,
then run `scuro uninstall`. See [Uninstall](docs/getting-started.md#uninstall) for
package removal and data retention.

## Host platforms

Use an x86-64 Linux host with hardware virtualization, `/dev/kvm`, systemd, cgroup v2,
and nftables. Ubuntu 26.04 is the reference host. CPU VMs are experimental on
Windows 11 with WSL2, and on [64-bit ARM Linux](docs/getting-started.md#arm-computers) such as a Raspberry Pi 5. [Host requirements](docs/getting-started.md#what-you-need) ·
[WSL2 requirements](docs/getting-started.md#windows-with-wsl2)

CPU VMs do not use the GPU, so they run on a host with any graphics card or none. GPU
passthrough requires a Linux host, an IOMMU, and an NVIDIA GPU of the Turing generation
(GTX 16, RTX 20) or newer. Scuro does not support AMD or Intel GPUs. See
[supported GPUs](docs/gpu.md#supported-gpus) and the [wipe limits](docs/gpu.md#memory-wipe).

## Security

Scuro’s security model covers what a VM boots, what it can access, and how it handles
credentials and data. The root helper checks the VM’s policy and verifies signed boot
files before startup. KVM isolates each VM, and the QEMU sandbox limits what its process
can access on the host. The policy router enforces network rules for guests with the
Scuro guest agent.

The supplied Debian machine gives you root access through `sudo` inside the VM. KVM and
the policy router still isolate it. For a verified, read-only root and an unprivileged
workload, build a workload image such as `base` or `workbench`, or use `scuro import-oci`.
[Compare guest profiles](docs/architecture.md#guest-profiles)

### Post-quantum protections

- **Secure channels.** Scuro uses hybrid X25519 and ML-KEM-768 key exchange and
  ML-DSA-65 authentication on its authenticated channels. This covers guest
  agent connections to the policy router and end-to-end VM connections.
- **Signed artifacts.** Scuro requires both Ed25519 and ML-DSA-65 signatures on
  guest images, kernels, read-only volumes, and release checksums.
- **Vault recovery.** Scuro uses X-Wing to protect the recovery data in a sealed
  vault backup. Generate the key pair with `scuro vault keygen`.

These protections apply to specific Scuro functions. External HTTPS, OpenSSH,
and TPM attestation use their own cryptographic settings.
[Security model](docs/security.md#post-quantum-protections)

Scuro relies on a trusted host and trusted image publishers. The host’s root user can
read guest memory, keys, and data. The guest profile determines which protections are
available. [Security model](docs/security.md) · [Guest profiles](docs/architecture.md#guest-profiles)

[Report a vulnerability privately](SECURITY.md).

## Documentation

- Run `scuro dashboard` to manage VMs and inspect their policies.
  [Dashboard guide](docs/dashboard.md) · [CLI reference](docs/cli.md)
- Use [Scuro Desktop](docs/desktop.md) to manage the same VMs and projects in a graphical interface.
- [Group VMs in a project](docs/projects.md) or [move a project to another host](docs/projects.md#move-or-back-up-a-project).
- Give an AI agent scoped access to VMs. [Agent setup](docs/agents.md)
- Define what a VM can reach and how it handles credentials and data.
  [Policy](docs/policy.md) · [Host access](docs/host-access.md) ·
  [Secrets](docs/secrets.md) · [Storage](docs/storage.md)
- Prepare a guest environment or connect paired hosts.
  [Images](docs/images.md) · [Importing](docs/import.md) · [Kernels](docs/kernel.md) · [Peers](docs/peers.md)
- See how Scuro works and which uses each guest profile supports.
  [Architecture](docs/architecture.md) · [Features and use cases](docs/features.md)

## License and trademarks

The Scuro™ core engine, CLI, and terminal dashboard are open-source software
licensed under the [Apache License, Version 2.0](LICENSE.txt). You can use, modify,
and distribute the source code under the terms of that license.

Scuro™ and the Scuro logo are trademarks of **@frizzoot** (Scuro Project). The
Apache 2.0 license does not grant permission to use our trade names, trademarks,
service marks, or product names.

You may use the name Scuro to describe unmodified official releases or state that
your software integrates with or runs on Scuro. Get prior written permission to
use Scuro or a confusingly similar name or logo to brand, distribute, or sell
modified forks, hosted services, or derivative products.
