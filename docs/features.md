# Scuro features and potential uses

Scuro is a lightweight, security-focused microVM engine for Linux. It brings virtual machine management, network isolation, encrypted storage and access control together in a single system.
Each Linux microVM has a name, an owner, and a policy. A guest with the Scuro guest agent reaches permitted services through the policy router.

You must trust root on the host, the hypervisor, and the publishers whose keys the host trusts. Ubuntu 26.04 is the reference host. The [release notes](https://github.com/frizzoot/Scuro/releases) list the tested host versions. WSL2 and GPU passthrough are experimental.

Scuro uses [post-quantum protections](security.md#post-quantum-protections)
for its network channels, signed files, and vault recovery data.
The type of the guest determines which protections a VM can use.

## Feature list

### Installation and guest profiles

| Feature | What it provides |
|---|---|
| Prebuilt CPU distribution | Debian, RPM and Arch packages contain the Scuro programs, the signed CPU kernel, the signed Debian image and the Debian policy. The standalone CPU archive includes an installer and uninstaller. The uninstaller keeps saved data by default. [Packages][packages] |
| Source installation | Clone Scuro and run the installer as your regular user. On a new host, it builds the programs, compiles and signs the CPU guest kernel, builds the Debian image and installs the host services. It can also use a signed kernel package from a publisher that the host trusts. It does not build the optional image `base`. [Getting started][start] |
| Host integration | KVM on x86-64 Linux, and on [64-bit ARM](getting-started.md#arm-computers) for CPU VMs, systemd services, cgroup v2 and nftables. The installer and `scuro doctor` check the host. During an upgrade, Scuro checks the kernel and starts no VM until the installation is complete. On WSL2, CPU VMs need a current WSL kernel and nested KVM. [Host compatibility][distros] |
| Native workload image | The Scuro kernel starts the guest agent as PID 1. The guest agent starts your program as a restricted user on a read-only root filesystem that dm-verity verifies. The VM can also have a scratch disk, a persistent vault and signed data volumes. [Guest profiles][arch] |
| Persistent Debian machine | A signed image installs Debian into an encrypted vault on the first boot. If the policy allows it, you log in over SSH with your key, and can change the whole system with `sudo`. `scuro create -connect Debian`, or Create and Connect in the dashboard, creates the VM and logs in to it. The first boot needs access to Debian archives. [Debian][debian] |
| Optional workload environments | Build Base for a short network check, Workbench to run commands and process files, or images for other applications and GPUs. [Image guide][images] |

### VM operation and containment

- **Process and device isolation.** Each VM you start uses KVM, a sandboxed QEMU process, its own UID on the host, cgroup limits, and only a few virtual devices. Namespaces, seccomp and firewall rules limit the processes on the host. The default guest has no USB or shared host directories. [Architecture](architecture.md) · [Hardening][hardening]
- **Lifecycle and recovery.** Run once or save a VM, start, stop cleanly or force power-off, pause, resume, restart, clone a saved configuration, rename and remove it. A start reports success only when QEMU runs the VM. A saved VM starts with its saved policy. If Scuro cannot confirm the cleanup of a GPU or a UID, no other VM can use it until root releases it. [Running VMs][run] · [GPU recovery](gpu.md#when-something-goes-wrong)
- **Inventory and diagnosis.** List running and stopped machines, inspect policy and recent refusals, read console logs, open the console of a VM and see if its CPU and memory settings fit the host. Scuro shows the health, the secure channel, the readiness of the application and the attestation of a VM separately. [CLI][cli] · [Boot trust][boot]
- **Live View.** The dashboard and Scuro Desktop can display one running VM on a page that updates automatically: its use of the CPU, memory and disks, the blocked requests, the recent activity, the data budget and the console log. A user can add a read-only rule for a blocked site after a review, and open a shell or an SSH login on the same page. The host interprets the control sequences of the guest, so the terminal of the user gets only text and styles. [Live View][live]
- **Controls of the owner and of root.** The daemon gets the identity of each caller from the kernel. Root sets which users can use Scuro. Owners can block network access or pause execution for their VMs, or block the network of one VM and still log in to it. Root can also block or pause the VMs of all users. If more than one block or pause applies to a VM, each of them must end first. Each Scuro user can see the list of all VMs. [Operations][run] · [Security][security]
- **Daemon recovery.** After a restart of only the daemon, Scuro reconnects to the VMs that still run and applies their policies again. Open connections close. After a restart of the root helper or a reboot of the host, the VMs must start again. [Operations][run]

### Connectivity and workload access

- **Declarative policies.** A JSON file sets the CPU, memory, image, disks, GPU and allowed connections of a VM. Presets include no network, read-only access to public websites, full Internet and the Debian package sources. A policy can allow only exact image digests and require protections. Network rules can change while the VM runs. Stop the VM before you change other settings. [Policy][policy]
- **Projects.** Create a project, create its VMs in it and connect them: one command changes both policies and lists the route. Each change checks that the policies allow exactly what the project lists, in the CLI or the dashboard, before a VM starts. [Projects](projects.md)
- **Controlled egress.** The policy router allows only the hosts, networks and ports in the policy, and checks each destination address. A policy can also limit HTTP methods, the connection rate, the bandwidth and the amount of data. A read-only rule limits HTTP methods and request bodies, but an allowed GET request can still send data. For other TCP connections, the router checks only the destination. [Policy][policy] · [Security][security]
- **Guest channels and local services.** The guest agent connects to the policy router over vsock, with TLS that protects against quantum computers. A connection between two VMs needs a `routes` rule in the policy of the caller and a `listen` rule in the policy of the receiver. Scuro can encrypt it from VM to VM. Services of the host and private networks need a rule in the policy and in the host firewall. [Channels][channels] · [Host access][host]
- **Interactive and scripted access.** Use SSH and port forwards from the host if the policy allows them. With `network.host_exec`, run commands or open a shell through the guest agent, and copy files to or from a guest. `scuro exec -tty` opens this shell in a VM without an SSH server, such as Workbench. The type of the guest determines the user of the command. In the Debian machine, `scuro exec` runs commands as root. [Running VMs][run]
- **Paired hosts, experimental.** VMs on different hosts can connect after you pair the hosts and the policies on both hosts allow the route. Only root can change the list of paired hosts. The connection uses the SSH service of the other host. You must trust root on a paired host. Peering does not share disks, and does not verify how the VMs of the other host booted. [Peers][peers]

### Images, kernels and boot evidence

- **Image construction and trust.** Build images from a list of packages and a fixed date of the package archive. Without a source checkout, a temporary, isolated VM builds them. Scuro signs each image, and checks the signature, the hashes and the release number before a start. You can allow a publisher key only for some image names. List, sign and delete images, copy a signed image to another host over SSH, and recover after an interrupted installation of an image. [Images][images]
- **Rebuilds with a review.** Scuro saves the recipe of an image that the isolated builder installs. `scuro upgrade -image` builds the image again with the same packages, or with a newer package archive. It first shows the changes. It installs nothing if the image changed after this review. [Upgrade][upgrade]
- **Signing key replacement.** Use `scuro image replace-key` when your private key is lost or may have leaked. It signs the images, the older builds that vaults need, and the volumes with a new key. The host then no longer trusts the old key. [Images][images]
- **Programs for 64-bit ARM, experimental.** An x86-64 host can run an image with the Debian packages for ARM. The VM translates the programs, and the host needs no other package. It is slower than an ARM computer. [Images](images.md#programs-for-arm-on-an-x86-64-computer)
- **Managed kernels.** Build, sign, verify and select CPU or optional GPU kernels. Scuro keeps older kernels, and refuses a kernel that is older than the lowest allowed release. A GPU kernel needs driver modules of the same version and a signed volume with the driver. [Kernels][kernel] · [GPU guide][gpu]
- **Container application import.** Convert an archive from `docker save` or an OCI layout into a signed native image with a VM policy. You can select directories of the container that are copied to the scratch disk and are writable. Scuro cannot pull from a registry, and cannot import images for more than one platform or with zstd layers. [Import guide][import]
- **Existing VM import.** Import a disk image, a libvirt definition or a QEMU command into a VM with its own copy of the disk and a console. Without the guest agent, the VM is isolated and has no network. In many Linux systems, you can install the guest agent for network access through the policy router, port forwards, health and a clean stop. The VM keeps its own system and kernel, and Scuro does not verify changes in them. [Import guide][import]
- **Measured boot.** A virtual TPM records what the VM booted. `scuro attest` verifies a new signature of this TPM and compares the record with the signed image. The host runs the virtual TPM, so you must trust the host. The policy digest in the output is not part of this signature. [Boot trust][boot]

### Storage and credentials

- **Ephemeral scratch.** A native guest can have an encrypted scratch disk with a new key for each start. The key exists only in the memory of the guest. A stop deletes the key and the disk. [Storage][storage]
- **Persistent vaults.** Keep encrypted data between starts. A virtual TPM can release the key only to the expected boot, and you approve each change of this boot. Back up a stopped vault, verify the backup, and restore it with the private recovery key and a compatible image. Generate a recovery key in the CLI or dashboard. Scuro uses X-Wing to protect the recovery data. A backup can include the signed image as a second file. You can start the restored vault on another host. [Storage][storage]
- **Read-only inputs.** Attach signed, read-only volumes with models and data. Programs write their results to the scratch disk or a vault, and you can copy them to the host. [Storage][storage]
- **Typed credentials.** Store General, API key, and Login secrets. Each secret belongs to one user, and the policy selects which VMs can use it. A VM gets only a placeholder. In HTTPS requests to the sites that you select, the policy router replaces it with the real credential. Between two VMs, one of the VMs gets the real credential. [Secrets][secrets]
- **Protection at rest.** If the host has a TPM, Scuro uses it to encrypt the stored secrets. Without a TPM, the secrets are in files that only root and the `scuro` user can read. A setting of the daemon can refuse this. [Secrets][secrets] · [Boot trust][boot]

### GPU, operator tools and automation

- **GPU assignment, experimental.** A Linux host with an IOMMU can give a whole NVIDIA card (Turing generation or newer) to a VM through VFIO. Scuro refuses other cards. Scuro checks the host first, and has commands to take the card and to return it. If the card drives the display, Scuro can return it automatically after a time limit. Root can reserve a card for Scuro across reboots. Each test covers one combination of card, driver and kernel. [GPU guide][gpu]
- **GPU memory handling.** With one supported card, the guest wipes the GPU memory that CUDA can allocate before the workload starts, and again when it ends. The check after the wipe reads samples of the memory. If the VM is forced off or the reset of the card fails, no other VM can use the card before a new wipe. [Memory wipe](gpu.md#memory-wipe)
- **Terminal dashboard.** Use the keyboard or the mouse to manage VMs, network rules, secrets, vaults and GPUs, and to see blocked requests. It has themes, a read-only mode and an idle lock. The daemon checks the permissions for each action. [Dashboard][dashboard]
- **Scuro Desktop.** This optional graphical app uses an existing Scuro installation. Create VMs, copy files, connect project members, and review policy changes before you apply them. It can also manage Scuro on other Linux computers over SSH. [Desktop guide](desktop.md) · [Download and setup instructions](https://github.com/frizzoot/Scuro-Desktop#install)
- **CLI and machine-readable output.** Most commands can print JSON for scripts. Scuro also has shell completion. Another program can follow a running VM with `scuro watch`, show its terminal with `scuro terminal`, and run many commands over one connection with `scuro session`. `scuro version` shows the installed and the running builds. [CLI][cli] · [Supply chain][supply]
- **AI agent integrations.** A skill teaches an AI agent how to use the `scuro` command. The MCP server gives it read-only tools by default. With flags, you allow it to start VMs and run commands in them, and limit the policies and the directory for files. [AI agent guide][agents]
- **Release and component inspection.** Each release has signed checksums. Use `scuro release verify` to check a downloaded file. You can build the Go programs again and get the same files. The software bill of materials (SBOM) lists the tools of the host and the packages of native images. It does not list all software in imported images or in files that you copy into an image. [Kernels][kernel] · [Supply chain][supply] · [Release verification][release]

## Potential use cases

| Use case | How to do it | Note |
|---|---|---|
| Give a coding assistant a disposable workspace | Start Workbench through MCP with a saved policy, copy a project into it, run its tests and copy the results out. | Limit the exchange directory and the allowed policies. Treat generated files and command output as untrusted. |
| Analyze unfamiliar files locally | Copy samples into a native VM without a network and with encrypted scratch. Copy only the analysis report out. | You select which files go back to the host. |
| Run an existing containerized tool with VM isolation | Import an OCI archive, select its writable directories and allow the sites that the program needs. | Check the entrypoint, the platform and the storage first. A base image without a program stops immediately. |
| Develop against a persistent Debian environment | Install packages, log in with SSH, and keep the project on the vault between starts. | The first boot downloads packages. Test a backup and a restore before you rely on the vault. |
| Evaluate a legacy Linux VM offline | Import a copy of its disk, start it without a network card, use the console and compare the behavior of the application. | The imported OS uses its own kernel. Add the optional agent only if the work needs connectivity. |
| Run a client that calls one authenticated API | Allow only the site of the API. The policy router puts the token or the HTTPS Basic credentials into the requests. | The site gets the credential. The VM can do all that the account of this API permits. |
| Test a small service topology | Allow the route in the policies of both VMs, forward one port of the service to the host, and remove the access during the test. | Add a check of the application itself. The health of the VM does not show if the application works. |
| Serve a local model to an AI agent | Give one GPU VM the card and a signed read-only model volume. Route requests to it from a separate AI agent VM. | Test your card and driver first. After a forced stop, the card can need a cleanup. |
| Exercise backup and controlled boot changes | Back up a stopped vault, verify it, restore on a test host and test a signed-image upgrade with its approved boot data. | A verified backup does not prove that the VM can unlock the vault. Check both. |
| Prove which image a VM booted | Allow only one image digest in the policy, start the VM, run `scuro attest` and keep its output with the test result. | You must trust the host. The result does not show changes after the boot. |
| Connect workloads across two owned hosts | Pair two hosts, allow one route in the policies on both hosts, and test the connection with and without it. | Experimental. You must trust root on both hosts. |

[packages]: getting-started.md#quick-start-from-a-package
[start]: getting-started.md#quick-start-from-source
[distros]: getting-started.md
[arch]: architecture.md#guest-profiles
[debian]: debian.md
[images]: images.md
[hardening]: hardening.md
[run]: running-vms.md
[gpu]: gpu.md
[cli]: cli.md
[boot]: boot-trust.md
[security]: security.md
[policy]: policy.md
[channels]: channels.md
[host]: host-access.md
[peers]: peers.md
[kernel]: kernel.md
[import]: import.md
[storage]: storage.md
[upgrade]: upgrade.md#image-rebuild
[secrets]: secrets.md
[dashboard]: dashboard.md
[live]: dashboard.md#live-view
[supply]: supply-chain.md
[agents]: agents.md
[release]: release.md#verify-the-release-tag
