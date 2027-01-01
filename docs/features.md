# Scuro features and potential uses

Scuro is a lightweight, security-focused microVM engine for Linux. It brings virtual machine management, network isolation, encrypted storage and access control together in a single system.
Each Linux microVM has a name, an owner, and a policy. A guest with the Scuro guest agent reaches permitted services through the policy router.

You trust the host administrators, the hypervisor, and the approved publishers. Ubuntu 26.04 is the reference host. Check the [release notes](https://github.com/frizzoot/Scuro/releases) for qualified host versions. WSL2 and GPU passthrough are experimental.

Scuro uses [post-quantum protections](security.md#post-quantum-protections)
for authenticated channels, signed artifacts, and vault recovery data.
The guest profile determines which protections a VM can use.

## Feature list

### Installation and guest profiles

| Feature | What it provides |
|---|---|
| Prebuilt CPU distribution | Debian, RPM and Arch packages bundle the Scuro programs, signed CPU kernel, signed Debian bootstrap image and Debian policy. The standalone CPU archive includes an installer and uninstaller. The uninstaller keeps saved data by default. [Packages][packages] |
| Source installation | Clone Scuro and run the installer as the intended user. On a fresh host it builds the programs, compiles and signs the CPU guest kernel, builds the Debian image and installs host services. An independently trusted signed kernel bundle can be supplied. The separate optional image named `base` is built explicitly. [Getting started][start] |
| Host integration | KVM on x86-64 Linux, and on [64-bit ARM](getting-started.md#arm-computers) for CPU VMs, systemd services, cgroup v2 and nftables. Installer preflight, `scuro doctor`, kernel verification and package/source upgrade guards help identify host and upgrade problems. WSL2 CPU operation needs a suitable Windows/WSL kernel and nested KVM. [Host compatibility][distros] |
| Native workload image | A Scuro kernel and PID 1 guest agent start the configured program as a restricted user over a dm-verity-verified read-only root. The workload may receive scratch, a persistent vault or signed data volumes. [Guest profiles][arch] |
| Persistent Debian machine | A signed bootstrap installs Debian into an encrypted vault on first boot. The operator logs in over a policy-granted host SSH route with their SSH key and administers a writable guest. `scuro create -connect Debian`, or Create and Connect in the dashboard, creates the VM and logs in to the boot it started. First boot needs access to Debian archives. [Debian][debian] |
| Optional workload environments | Build Base for a short network check, Workbench for command execution and file processing, or specialized application and GPU images with the relevant prerequisites. [Image guide][images] |

### VM operation and containment

- **Process and device isolation.** Each VM you start uses KVM, a sandboxed QEMU process, a dedicated host user ID, cgroup resource controls, and a minimal device model. Namespaces, seccomp and host firewall rules constrain the host-side processes. The default guest has no USB or shared host folders. [Architecture](architecture.md) · [Hardening][hardening]
- **Lifecycle and recovery.** Run once or save a VM, start, stop cleanly or force power-off, pause, resume, restart, clone a saved configuration, rename and remove it. Saved starts reuse the recorded policy. Dirty device and UID guards preserve uncertain cleanup for administrative recovery. [Running VMs][run] · [GPU recovery](gpu.md#when-something-goes-wrong)
- **Inventory and diagnosis.** List running and stopped machines, inspect policy and recent refusals, read console logs, attach to a supported guest console and inspect resource fit. Health, secure-channel enrollment, application readiness and verified attestation are distinct observations. [CLI][cli] · [Boot trust][boot]
- **Owner and administrator controls.** The daemon checks the host socket caller's identity. Administrators manage the host access list. Owners can block network access or pause execution for their VMs. Host root can apply a hold to all VMs. Independent holds must be released before affected work resumes. Authorized host users can see the shared VM list. [Operations][run] · [Security][security]
- **Daemon recovery.** After a daemon-only restart, Scuro can reconnect to proven live instances and restore their policy context. Existing streams drop. A helper or host restart has a different recovery path. [Operations][run]

### Connectivity and workload access

- **Declarative policies.** Strict JSON specifies resources, guest/image requirements, disks, GPU, communications and allowed destinations. Presets include no network, public web read, full Internet and Debian sources. Policies can pin image digests and require protections. A live update checks the applicable network rules again. Stop the VM before changing other settings. [Policy][policy]
- **Projects.** Create a project, create its VMs in it and connect them: one command changes both policies and lists the route. Each change checks that the policies allow exactly what the project lists, in the CLI or the dashboard, before a VM starts. [Projects](projects.md)
- **Controlled egress.** The policy router enforces host, CIDR and port rules, destination address checks, optional HTTP method restrictions, connection rate, bandwidth and byte budgets. Read-only HTTP limits methods and bodies. A permitted GET request can still send data. Opaque TCP grants cover destinations, rather than application-level identity. [Policy][policy] · [Security][security]
- **Guest channels and local services.** Native agents reach the policy router over vsock with an authenticated TLS channel with hybrid key exchange and ML-DSA-65 authentication. A route between VMs needs a caller-side route and a listener grant from the receiver. End-to-end channels can protect VM-to-VM streams. Host services and private networks require the corresponding host firewall and VM grants. [Channels][channels] · [Host access][host]
- **Interactive and scripted access.** Use host-to-guest forwarding and SSH for a permitted guest listener. With `network.host_exec`, run commands or open a shell through the guest agent, and copy files to or from a guest. The guest profile determines the account. On the Debian machine, `scuro exec` gives guest administrator access. [Running VMs][run]
- **Paired hosts, experimental.** Administrator-managed peer pins, explicit pairing and routes authorized at both ends allow named workloads on different hosts to communicate. The SSH carrier can reuse an existing SSH service. Remote-host administrators enter the trust boundary. Peering provides neither shared disks nor remote boot attestation. [Peers][peers]

### Images, kernels and boot evidence

- **Image construction and trust.** Build package-based images from specs, workloads and pinned snapshots. Outside a source checkout, they build in a temporary, isolated VM. Sign manifests, scope publisher keys by name, pin expected artifacts, check kernel/root hashes, and enforce release floors. Inspect, sign, remove or prune images, transfer a signed native image over SSH, and recover or reconcile interrupted publication. [Images][images]
- **Managed kernels.** Build, sign, verify, inspect and select CPU or optional GPU kernel releases. Retained generations and rollback checks support controlled updates. The GPU path requires matching driver modules and a signed driver volume where applicable. [Kernels][kernel] · [GPU guide][gpu]
- **Container application import.** Convert a supported single-platform Docker-save or OCI-layout archive into a signed native image with a VM policy. Explicit writable directories can be seeded onto scratch. Registry pulls, multi-platform images and zstd layers are outside this import path. [Import guide][import]
- **Existing VM import.** Import supported disk formats, libvirt definitions or supported QEMU descriptions into a VM with its own disk copy and console. An agentless guest has host containment and no network. A compatible imported Linux guest can add the guest agent for mediated connectivity, forwarding, health and clean stop. Its own mutable OS and kernel retain their original trust model. [Import guide][import]
- **Measured boot.** A supported guest can enroll a virtual TPM key. `scuro attest` verifies a fresh quote and compares boot measurements with the signed image. The host runs the virtual TPM. The currently displayed policy digest is separate from the TPM-signed measurements. [Boot trust][boot]

### Storage and credentials

- **Ephemeral scratch.** Native guests can use a per-run encrypted scratch disk with a fresh guest-memory key. Stop discards the key and scratch contents. [Storage][storage]
- **Persistent vaults.** Keep encrypted data across starts, optionally bind the key to the expected boot using a virtual TPM, and perform explicit approved vault upgrades. Back up a stopped vault, verify the backup, and restore with its recovery material and compatible boot artifacts. Generate a recovery key in the CLI or dashboard. Scuro uses X-Wing to protect the recovery data. An optional companion file carries the signed image. [Storage][storage]
- **Read-only inputs.** Attach signed read-only volumes for models and data under the supported guest mount points. Writable outputs can go to scratch, a vault or an explicit host copy operation. [Storage][storage]
- **Typed credentials.** Store owner-scoped General, API key, and Login secrets. You can check revisions before you change values. Policies specify which VMs can use a secret. For supported outgoing HTTPS requests the policy router can replace a placeholder with a credential for a configured destination. VM-to-VM swaps and verification have different exposure boundaries. [Secrets][secrets]
- **Protection at rest.** Host TPM sealing can protect stored credentials when available. Operators can require sealing to prevent plaintext fallback. This host mechanism is separate from guest virtual-TPM vault sealing. [Secrets][secrets] · [Boot trust][boot]

### GPU, operator tools and automation

- **GPU assignment, experimental.** Supported Linux hosts can hand a whole NVIDIA card (Turing generation or newer) to a VM through VFIO/IOMMU. Scuro refuses other cards, and CPU VMs do not need one. Scuro provides preflight, handoff/return controls, driver volumes and device quarantine. Scuro can return a temporary display GPU to the host after a timeout. Administrators can reserve a GPU across reboots. The qualified unit is a specific card, driver and kernel combination. [GPU guide][gpu]
- **GPU memory handling.** On supported single-card configurations the guest wipes allocatable CUDA memory before the workload starts and attempts a wipe on exit. Verification samples memory. Forced exit and unsuccessful reset have explicit cleanup paths. [Memory wipe](gpu.md#memory-wipe)
- **Terminal dashboard.** Keyboard and mouse workflows cover machines, network policy, host state, credentials, vaults and devices. Operators can inspect refusals, take scoped actions, and use display settings, read-only mode and an idle lock. Authorization is enforced by the backend. [Dashboard][dashboard]
- **Scuro Desktop.** This optional graphical app uses an existing Scuro installation. Create VMs, copy files, connect project members, and review policy changes before you apply them. [Desktop guide](desktop.md) · [Download and setup instructions](https://github.com/frizzoot/Scuro-Desktop#install)
- **CLI and machine-readable output.** JSON inventory and lifecycle results, guest command output and status, shell completion, version reporting and diagnostics support operator scripts. Build reports distinguish installed from running components. [CLI][cli] · [Supply chain][supply]
- **AI agent integrations.** A portable skill documents CLI workflows. A local stdio MCP server defaults to read-only tools. Explicit flags grant scoped lifecycle and exec access, limit startable policies and confine file exchange. Optional Pi and local model workflows have separate prerequisites. [AI agent guide][agents]
- **Release and component inspection.** Deterministic Go build settings, build identities, checksums and release signatures support artifact verification. The software bill of materials (SBOM) records host tool versions and verified native image packages. Coverage of imported software, application dependencies and files copied into images varies by build. Use `scuro release verify` to verify a downloaded asset. [Kernels][kernel] · [Supply chain][supply] · [Release verification][release]

## Potential use cases

| Use case | How the features fit | Condition to make explicit |
|---|---|---|
| Give a coding assistant a disposable workspace | Start Workbench through MCP using a saved policy, copy in a project, run its tests and export selected results. | Limit the exchange folder and allowed policies. Treat generated files and command output as untrusted. |
| Analyze unfamiliar files locally | Copy samples into a native VM with offline policy and encrypted scratch. Export only the analysis report. | The operator selects which outputs cross back to the host. |
| Run an existing containerized tool with VM isolation | Import a supported OCI archive, seed its writable directories and grant the network destinations its entrypoint needs. | Confirm entrypoint, platform, readiness and storage needs. A base image alone may exit immediately. |
| Develop against a persistent Debian environment | Install packages over the Debian-source policy, SSH in, keep project state on the vault and restart between sessions. | Plan for first-boot downloads and check a restore before relying on the vault. |
| Evaluate a legacy Linux VM offline | Import a copy of its disk, boot with no virtual NIC, inspect the console and compare application behavior. | The imported OS uses its own kernel. Add the optional agent only if the work needs connectivity. |
| Run a client that calls one authenticated API | Limit egress to the endpoint and let the policy router substitute the token or HTTPS Basic credentials on supported requests. | The destination gets the credential. A destination grant still permits the operations the API account authorizes. |
| Test a small service topology | Give client and service VMs reciprocal policy grants, expose a single service port to the host, then revoke access during the test. | Set a real application-level readiness check as well as VM health. |
| Serve a local model to an AI agent | Give one GPU VM the card and a signed read-only model volume. Route requests to it from a separate AI agent VM. | Validate the exact NVIDIA configuration and plan for cleanup after abnormal exit. |
| Exercise backup and controlled boot changes | Back up a stopped vault, verify it, restore on a test host and test a signed-image upgrade with its approved boot data. | Successful archive verification and successful guest unlock are separate checks. |
| Demonstrate a build's boot identity | Pin a native image, boot it, verify a fresh TPM quote and retain the signed image identity with the test result. | Boot evidence assumes a trusted host and does not establish continued application integrity. |
| Connect workloads across two owned hosts | Pair two hosts, grant one named route in both policies and test access and revocation over the peer carrier. | Experimental. Each host's administrator is trusted for its workload identities. |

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
[secrets]: secrets.md
[dashboard]: dashboard.md
[supply]: supply-chain.md
[agents]: agents.md
[release]: release.md#verify-the-release-tag
