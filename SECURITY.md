# Security policy

During alpha development, only the newest release gets security fixes. A fix goes to `main` and into a new release. To get it, [upgrade](docs/upgrade.md). The prebuilt alpha packages are CPU-only releases for the Debian machine. See the [release notes](https://github.com/frizzoot/Scuro/releases) for qualified host versions.

CPU operation on WSL2 and on 64-bit ARM is experimental. GPU passthrough supports only [NVIDIA GPUs of the Turing generation or newer](docs/gpu.md#supported-gpus) and requires a separate guest kernel and driver. GPU memory wipe guarantees apply to specific single-GPU configurations.

## Report a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/frizzoot/Scuro/security/advisories/new) to contact the maintainer, [@frizzoot](https://github.com/frizzoot).

If the form is unavailable, ask @frizzoot to arrange a private GitHub channel. Wait for a private channel before you share details or evidence.

Include the following information.

- The Scuro version and revision.
- The guest profile and the relevant policy and host settings.
- What the attacker can control.
- The effect on the system or its users.
- The source of each observation, such as code review, fixture checks, or tests on a host.

Use test data. Remove keys, credentials, and private workload data before you send the report.

## Trust boundaries

You trust host root, the host kernel, KVM, QEMU, and Scuro host services. Your guest profile determines which guest kernel, guest agent, and publishers you also trust.

Host root can inspect guest data, memory, and keys. The host provides the virtual TPM that records boot measurements. Attestation relies on a trusted host.

- **Native workloads** run from a verified root with workload privilege
  restrictions and policy-mediated networking.
- **The Debian machine** verifies the bootstrap image and the first-boot
  package list. Its installed system is writable, lives in an encrypted
  vault and is administered as root inside the VM. The VM and policy router
  form the isolation boundary.
- **Imported operating systems** boot their own kernel. The signature covers
  the starting disk template. An agentless guest runs offline. The optional
  service agent adds selected channels and lifecycle functions.

See [guest profiles](docs/architecture.md#guest-profiles) and
[measured boot](docs/boot-trust.md#limits) for the protections and limits of each
profile.

Experimental [peering](docs/peers.md) uses SSH transport and administrator-managed
host pins. Each host authorizes its side of a route. Pairing extends trust to
the peer's root and helper for the identities of its VMs. Peer certificates
authenticate names and keys. Boot attestation is a separate check.

Scuro uses [post-quantum protections](docs/security.md#post-quantum-protections)
for its authenticated channels, artifact signatures, and vault recovery data.
See the security model for the scope of each protection.

## What to report

Report ways that a workload, local caller, paired host or untrusted input can
cross a documented boundary. Relevant examples include:

- A guest escapes its sandbox, a caller acts on another owner's VM, or
  optional MCP tooling grants access beyond its documented scope.
- Traffic bypasses a policy, a route stays authorized after revocation, or a
  credential reaches an unintended destination.
- Installation, import or boot accepts a tampered artifact, the wrong
  publisher, a missing signature, or a release that violates its rollback floor.
- An authenticated Scuro link accepts a different key exchange or identity
  algorithm from the one it requires.
- An update, recovery or cleanup bypasses approval or loses protected vault
  data or the boot inputs needed to unlock it.

See [security and what you trust](docs/security.md) for the defaults and
explicit opt-outs. Release checksum signatures, kernel publishers and image
publishers have separate trust roles. [Package verification](docs/release.md)
covers the checksum signature and the exact selected download.

## Applying fixes

Apply fixes to the affected host components and artifacts. For a guest agent fix, rebuild the affected image or install a trusted replacement.

Before you change the boot for a sealed vault, stop the VM. Back up the vault. Keep the required boot artifacts. Approve the boot change before you start the VM with the new image. For Debian user-space updates, use `apt` inside the guest.

See [when to rebuild](docs/when-to-rebuild.md) and [vault handling](docs/storage.md#vaults).
