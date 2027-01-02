# How Scuro works

Each Scuro VM runs in its own QEMU process. The daemon manages VM state and policy. When the CLI, terminal dashboard, or MCP server sends a request, the daemon checks the caller's permissions. The policy router shares the daemon's unprivileged host process and applies each VM's network rules.

The root helper handles operations that require host root. It validates the startup request independently of the daemon, checks signed boot files, and prepares storage and devices. It launches each VM in its own QEMU sandbox.

In the native workload profile, the guest agent mounts the verified root filesystem and prepares storage. It restricts the workload's privileges before startup. The guest agent sends connection requests to the policy router over vsock, a socket between the VM and host. Compatible imported Linux guests can use the guest agent for networking, health checks, and clean shutdown.

See [Security](security.md) for what you trust.

## System components

| Component | Role |
|---|---|
| CLI and terminal dashboard | Show VM status and send requests to the daemon. The daemon authorizes the requests. |
| Policy | Defines VM resources, access, and security requirements. Scuro rejects the complete policy if it finds unknown fields, duplicate keys, invalid values, or input above the size limit. |
| Daemon | Manages VM state, ownership, saved VMs, and active policies. The kernel supplies the caller's identity. |
| Root helper | Runs as root. It verifies signatures, selects paths and UIDs, manages devices and cgroups, and starts QEMU. It validates requests independently of the daemon. |
| VM builder and QEMU sandbox | The VM builder configures QEMU without a virtual network card or shared directories. The QEMU sandbox restricts that process. See [Hardening](hardening.md). |
| Policy router | Uses the vsock context ID to identify the VM. It resolves destination names, checks addresses, and applies network rules. It shares a process with the daemon. |
| Guest agent | Runs as PID 1 in a native guest. It mounts disks, manages channel keys, and starts the native workload or the Debian system. |
| Channels | TLS 1.3 with hybrid key exchange and ML-DSA-65 authentication on Scuro links ([channels](channels.md)) |
| Image trust | Hybrid signatures, publisher permissions, kernel and root filesystem hashes, and rollback checks ([images](images.md)). |
| Network rules and firewall | The policy router checks destination addresses. The kernel applies separate nftables rules. |
| Agent tools (MCP and the portable skill) | MCP provides read-only tools by default. If you enable run tools, they use saved policies. Copy tools use the specified directory. The daemon checks ownership. See [AI agents](agents.md). |

When secure channels are on, the root helper holds the policy router's private key. The daemon can request TLS handshakes, change policies, and use credentials. It cannot read the private key from the root helper.

## What happens when you start a VM

1. **Authorize.** The daemon gets the caller's identity from the kernel. It validates the policy, checks ownership and access to secrets, and identifies the required channels.
2. **Verify boot files.** The root helper validates the policy independently. It checks the image signature, required image digest, rollback record, and volumes.
3. **Prepare the host.** The root helper reserves a UID on the host and a vsock context ID for the VM. It checks GPU requirements and prepares storage, the TPM, and the peer identity. It starts QEMU in its cgroup and sandbox.
4. **Boot the guest.** The daemon records the VM owner and policy for that vsock context ID. In a native guest, the guest agent mounts the verified root and loads permitted modules. It locks module loading, enrolls its key and prepares storage. A native workload runs on the verified root. For Debian, the guest agent switches to the vault before starting `sshd`.
5. **Check connections.** Guests with the guest agent use local proxies for network access. The policy router identifies the VM and applies its network policy. Both policies must allow a VM-to-VM route. `scuro policy apply` checks open streams against the new policy.
6. **Stop.** Scuro removes the VM from routing and ends its processes. It returns files to their owner and releases the VM's resources. If GPU cleanup is incomplete, Scuro records that the GPU needs cleanup before reuse.

A successful start means that QEMU started. Check guest health, channel enrollment, and attestation separately.

## Guest profiles

The `native` tier covers two guest profiles. Both boot Scuro's kernel and guest agent.
The image's workload description determines which root filesystem the running system uses.

| Kind | Gets | Does not get |
|---|---|---|
| Native workload | Verified read-only root, module lock, unprivileged workload, network through the policy router, encrypted scratch, optional vault and boot measurements | Protection from root on the host |
| Debian machine (`root: vault`) | Signed bootstrap image, module lock, network through the policy router, host-side HTTPS credential swap, encrypted writable system and bootstrap measurements before `sshd` starts | Read-only system root, workload privilege restrictions, isolation of the guest agent from guest root ([B5](security.md#what-a-guest-cannot-do)), attestation of the installed OS or caller-side VM-to-VM credential swap |
| Imported VM without the guest agent | Isolation by KVM and the QEMU sandbox, a signed disk template, owners, console and lifecycle | Network access, native hardening, verified root or attestation |
| Imported Linux with the guest agent installed | Channels, proxies, forwarding, health and clean stop on its own kernel | Verified root, workload privilege restrictions, Scuro scratch and vault, native measurements or `network.secrets` |

Boot measurements require a virtual TPM.

- **Native workload.** Use `scuro build` with `base`, `workbench` or your own workload specification.
  Use `scuro import-oci` for a container archive.
- **Debian machine.** Use the supplied `debian` bootstrap image. This is the default for `scuro create`.
- **Imported VM.** Use `scuro import` for an existing disk. For a supported Linux image,
  run `scuro agent install NAME` on the host to add the [guest agent](import.md#install-it).

An imported VM's disk changes as it runs. Its signature covers the starting template, not its current contents. See
[importing](import.md). For what the native profile keeps a guest from doing, see
[What a guest cannot do](security.md#what-a-guest-cannot-do).

## What each feature depends on

| Needs | Features |
|---|---|
| **Nothing in the guest** (works for any OS) | KVM isolation, QEMU sandbox, limits, host firewall, signed disk, owners, GPU passthrough, console, logs, lifecycle, virtual TPM device, dashboard |
| **The guest agent** (on a Linux kernel with the right options) | Network through the policy router, authenticated channels, VM-to-VM routes, forwarding, health and clean stop. SSH also needs a guest SSH server and policy permission. Native guests add host-side HTTPS credential swap, GPU memory wipe, encrypted scratch, vaults, signed volumes and measured boot. Only the native workload profile adds workload restrictions and caller-side VM-to-VM credential swap |
| **Scuro guest kernel** | Direct boot to a verified root without an initrd. The signed manifest and TPM measurements include the kernel hash. Other features include kernel hardening and the GPU module lock. |

## Limits worth knowing

- A `full` egress rule allows a TCP connection to a host name. It does not check the server name in TLS, so other
  sites on the same server can be reachable too. `read_only` rules limit HTTP methods and bodies, not what a GET can carry.
- Credential swap needs verified TLS to the named destination. Plain HTTP is refused even on port 443.
- A guest process cap is not implemented, so a nonzero `resources.max_pids` is refused.
- Pairing two hosts does not allow a route. The policies on both hosts must allow it ([peers](peers.md)).
- Direct boot uses signed-manifest checks, not guest firmware Secure Boot. Host Secure Boot sealing and guest module
  signing are separate.
