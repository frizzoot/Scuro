# Documentation

Read [Getting started](getting-started.md) to install Scuro and start a VM. After installation, [try one isolated task](recipes.md#try-one-isolated-task) with the supplied Debian bootstrap image. See [Recipes](recipes.md) for more examples. See [Features and use cases](features.md) for supported guest profiles and examples.

The guides follow the screens of the dashboard: Home, Machines, Network, Assets, Access and Host. `scuro help` lists the commands in the same groups. In a terminal, `scuro help guide` lists the guides and `scuro help guide NAME` shows one. NAME is the file name without `.md`, such as `scuro help guide storage`.

<!-- Made from index.json: go test ./docs -update -->

## Start here

| Page | What it covers |
|---|---|
| [Overview](../README.md) | What Scuro is, and a quick start |
| [Getting started](getting-started.md) | Install Scuro from a package, an archive or the source, then start the first VM |
| [Scuro Desktop](desktop.md) | Use the optional graphical app on Linux or Windows 11 with WSL2 |
| [Verify a release](release.md) | Check the release tag and the signed checksums of a download |
| [Features and use cases](features.md) | Supported guest profiles and what each feature is for |
| [Recipes](recipes.md) | Try one isolated task, set up a coding agent, test a Git repo offline, import a container or VM, or emulate an ARM computer |

## Home

| Page | What it covers |
|---|---|
| [Projects](projects.md) | Group VMs, connect them and check which of them may reach each other |

## Machines

| Page | What it covers |
|---|---|
| [Running VMs](running-vms.md) | Start, stop, owners, health, exec, copy, ssh, pause |
| [The Debian machine](debian.md) | A plain Debian machine to log in to, with its system in the vault |
| [AI agents](agents.md) | The skill, the MCP server and a local model for a coding agent |

## Network

| Page | What it covers |
|---|---|
| [Host access](host-access.md) | The host firewall, services on the host, files between host and VM |
| [Peers](peers.md) | Connect VMs across hosts (experimental) |

## Assets

| Page | What it covers |
|---|---|
| [Images](images.md) | Build, sign, update and move images |
| [Importing](import.md) | Import a VM disk or container image and install the optional guest agent |
| [Kernels](kernel.md) | The two hardened guest kernels, and keeping them current |
| [Storage](storage.md) | Scratch disk, vaults, backups and read-only volumes |
| [When to rebuild](when-to-rebuild.md) | Which layer to change for which job |

## Access

| Page | What it covers |
|---|---|
| [Policy](policy.md) | What a VM may reach, its limits and resources |
| [Secrets](secrets.md) | Store credentials on the host and control which workloads can use them |

## Host

| Page | What it covers |
|---|---|
| [GPUs](gpu.md) | Assign a GPU, use it in a VM, and check memory wipe support |
| [Upgrading](upgrade.md) | Bring the kernels, images and VMs up to date after a Scuro upgrade |

## Security and trust

| Page | What it covers |
|---|---|
| [Security](security.md) | What you trust, what the policy router sees, what happens on failure |
| [How Scuro works](architecture.md) | System components and the VM startup sequence |
| [Measured boot](boot-trust.md) | Measured boot and scuro attest |
| [Secure channels](channels.md) | Secure links and end-to-end encryption |
| [Hardening](hardening.md) | The guest, QEMU and host services |
| [Supply chain](supply-chain.md) | What is inside Scuro and how to check it |

## Reference

| Page | What it covers |
|---|---|
| [Command reference](cli.md) | Commands by screen, shell completion, JSON and exit codes |
| [Dashboard](dashboard.md) | Mouse and keyboard controls, plus a guide to each screen |
| [Compatibility and support](compatibility.md) | What stays the same in later versions, and what is supported |
| [Terms](glossary.md) | The terms used in Scuro and its guides |
| [Reporting vulnerabilities](../SECURITY.md) | How to report a security problem |

<!-- End of the tables made from index.json -->

Write these pages in clear, direct language, for a Linux user who is new to Scuro. Connect the
sentences, so that the reader sees why each step is necessary. Use the terms in the
[glossary](glossary.md) and the exact text of dashboard labels and commands. The
[writing rules](../CONTRIBUTING.md#writing-rules) have the details.

To add a page, add it to [index.json](index.json) in the group it belongs to.
