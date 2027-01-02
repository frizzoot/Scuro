# Security policy

During alpha development, only the newest release gets security fixes. A fix goes to `main` and into a new release. To get it, [upgrade](docs/upgrade.md). The prebuilt alpha packages are CPU-only releases for the Debian machine. See the [release notes](https://github.com/frizzoot/Scuro/releases) for the tested host versions.

CPU operation on WSL2 and on 64-bit ARM is experimental. GPU passthrough supports only [NVIDIA GPUs of the Turing generation or newer](docs/gpu.md#supported-gpus) and requires a separate guest kernel and driver. The wipe of GPU memory is tested only with one GPU.

## Report a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/frizzoot/Scuro/security/advisories/new) to contact the maintainer, [@frizzoot](https://github.com/frizzoot).

If the form is unavailable, ask @frizzoot to arrange a private GitHub channel. Wait for a private channel before you share details or evidence.

Include the following information.

- The Scuro version and revision.
- The guest profile and the relevant policy and host settings.
- What the attacker can control.
- The effect on the system or its users.
- How you found the problem, such as a code review or a test on a host.

Use test data. Remove keys, credentials, and private workload data before you send the report.

## Trust boundaries

You trust host root, the host kernel, KVM, QEMU, and Scuro host services. Your guest profile determines which guest kernel, guest agent, and publishers you also trust.

Host root can inspect guest data, memory, and keys. The host provides the virtual TPM that records boot measurements. Attestation relies on a trusted host.

- **Native workloads** run from a verified root filesystem as a restricted user.
  The policy router controls their network.
- **The Debian machine** verifies the bootstrap image and the first-boot
  package list. Its installed system is writable, lives in an encrypted
  vault, and its user can become root in the VM. The VM and the policy router
  isolate it from the host.
- **Imported operating systems** boot their own kernel. The signature covers
  the starting disk template. Without the guest agent, they have no network.
  The optional guest agent adds the network and a clean stop.

See [guest profiles](docs/architecture.md#guest-profiles) and
[measured boot](docs/boot-trust.md#limits) for the protections and limits of each
profile.

Experimental [peering](docs/peers.md) uses SSH and a list of
trusted hosts that only root can change. Each host checks its side of a route. If
you pair a host, you trust its root for the identities of its VMs. The
certificates confirm names and keys. They do not show what a VM booted.

Scuro uses [post-quantum protections](docs/security.md#post-quantum-protections)
for its network channels, signatures, and vault recovery data.
See the security guide for what each protection covers.

## What to report

Report how a VM, a local user, a paired host or an untrusted file can do more
than the documentation allows. Examples:

- A guest gets access to the host, a user controls the VM of another user, or
  the MCP server allows more than its documentation says.
- A connection does not follow the policy, a route still works after you removed
  it, or a credential goes to the wrong site.
- An installation, an import or a start accepts a changed file, the wrong
  publisher, a missing signature, or a release older than the lowest allowed one.
- A Scuro connection accepts another key exchange or another signature
  algorithm than the required one.
- An update, a recovery or a cleanup runs without the necessary approval, or
  loses vault data or the boot files that unlock a vault.

See [security and what you trust](docs/security.md) for the defaults and
the settings that turn a protection off. Releases, kernels and images have
separate signing keys. [Package verification](docs/release.md)
describes how to check a downloaded file.

## Applying fixes

Install the new release. For a fix in the guest agent, rebuild the affected image or install a trusted replacement.

Before you change the boot for a sealed vault, stop the VM. Back up the vault. Keep the image and the kernel that it needs. Approve the boot change before you start the VM with the new image. For Debian user-space updates, use `apt` inside the guest.

See [when to rebuild](docs/when-to-rebuild.md) and [vault handling](docs/storage.md#vaults).
