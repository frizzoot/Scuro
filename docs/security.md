# Security and what you trust

Scuro's security model covers what a VM boots, what it can access, and how it handles credentials and data. The root helper checks the VM's policy and verifies signed boot files before startup. KVM isolates each VM, and the QEMU sandbox limits what its process can access on the host. The policy router enforces network rules for guests with the Scuro guest agent.

Native guests can use a verified root filesystem, measured boot, and encrypted storage for temporary or persistent data. The policy router can use host-held credentials for supported HTTPS requests. The guest profile determines which protections are available. The VM's policy can require those protections.

Scuro relies on a trusted host and trusted image publishers. The host's root user can read guest memory, keys, and data.

The default Debian policy requires a virtual TPM to record boot measurements and a secure channel between the guest and host. Scuro verifies the bootstrap image, then installs a writable Debian system into an encrypted vault. The [guest profile comparison](architecture.md#guest-profiles) explains what each profile protects.

The trust boundary includes the host kernel, KVM, and QEMU. For native images, it also includes the guest kernel and guest agent. You must trust all of them.

To report a vulnerability, see the [security policy](../SECURITY.md).


## Post-quantum protections

| Protection | Where Scuro uses it |
|---|---|
| Hybrid key exchange | Authenticated Scuro links require TLS 1.3 with `X25519MLKEM768`. This combines X25519 with ML-KEM-768 to protect session keys against attacks on either algorithm alone. Both ends require the group before they exchange application data. |
| Post-quantum authentication | Scuro uses ML-DSA-65 certificates on its authenticated TLS links. This covers the guest agent, the policy router, end-to-end VM links, and the Scuro link between paired hosts. |
| Hybrid signatures | Scuro requires both Ed25519 and ML-DSA-65 signatures on guest images, kernels, read-only volumes, and release checksums. |
| Vault recovery | X-Wing combines X25519 and ML-KEM-768 to protect the copy of the virtual TPM state used to recover a stopped vault. |

External HTTPS sessions and SSH carry their own cryptographic settings. The SSH
transport between hosts is separate from the Scuro TLS link it carries. TPM
quotes also use separate keys. These protections rely on a trusted host and
trusted publishers. See [Secure channels](channels.md), [Vault backups](storage.md#back-up-a-vault),
and [Release verification](release.md#verify-the-release-tag).

## What a guest cannot do

These checks describe the default native workload profile. The supplied Debian
machine and imported disks have different boundaries. See
[guest profiles](architecture.md#guest-profiles).

| It cannot | Because |
|---|---|
| Reach the network except through the policy router | There is no network card. The only path is vsock to the policy router, which applies the policy ([policy](policy.md)) |
| Reach the host's own services | The host's addresses are closed unless both the policy and the host firewall allow a port ([host access](host-access.md)) |
| Replace the key of its secure channel | The policy router saves the first key that a VM presents and refuses a different one ([channels](channels.md)) |
| Read credentials used for router-side HTTPS swaps | The workload gets a placeholder. The policy router substitutes the value for the configured destination over verified TLS. VM-to-VM swaps can supply the real credential to the caller's agent. Rules with `verify: true` give it to the receiving workload ([secrets](secrets.md)) |
| Read the TPM, scratch key or vault key | The unprivileged workload has no access to the TPM device or to the disk keys in the guest kernel ([boot trust](boot-trust.md), [storage](storage.md)) |
| Skip the memory wipe or the hardening | The guest agent applies them before the workload runs ([hardening](hardening.md), [GPUs](gpu.md#memory-wipe)) |

The [Debian machine](debian.md) keeps KVM isolation, the QEMU sandbox, the host firewall
and policy routing, including HTTPS credential swap on the host. Its guest kernel also
locks module loading.

In the [security diagram](https://scuro.io/#security-enforcement), B5 separates an
unprivileged native workload from `scuro-agent`. In Debian, guest root can use the TPM,
access the mounted scratch disk and vault, and read channel keys in the guest agent's
memory. The guest agent clears its copies of the disk keys after it sets up encryption. Guest root cannot replace
the channel key, but can read it.

## What the router sees

| Traffic | The policy router sees |
|---|---|
| Opaque egress rules | Destination, port, timing and size, not the content |
| `read_only` rules | The plain text of requests and responses. The policy router terminates TLS with a per-VM CA that only that VM trusts |
| Swapped credentials | The real value, in memory, while it swaps |
| VM-to-VM with end-to-end on | Which VMs talk, on which port, when and how much. Not the content |
| VM-to-VM without end-to-end | The plain text between its two TLS sessions |
| Across paired hosts, end-to-end on in both | The same metadata, on both hosts. Not the content |
| `forward`, `ssh`, `cp` | The host is an endpoint. When routed through Scuro, these operations use its guest-to-host channel |

The daemon holds the inspection keys and usable credentials. When secure channels are on,
the root helper holds the policy router's private key. A compromised daemon cannot copy
that key out, but it can request handshakes and change policy while it runs.

## What the host can read

Root on the host can read every guest's memory, keys and secrets, and anyone who can run as the `scuro` user can read
stored secrets. Measured boot shows what a guest booted. It does not show that the host is honest. Only
confidential-computing hardware (AMD SEV-SNP, Intel TDX) prevents this, and Scuro does not support it yet.

| Thing | Exposed to host root? |
|---|---|
| Guest memory and keys | Yes |
| Vault data | Yes: root can read the vTPM state or guest memory |
| Stored secrets | Yes. When enabled, TPM sealing protects against a copied disk. Without a usable TPM, unsealed secrets can be stored as private plaintext files |
| Attestation | The host runs the TPM, so a quote proves a boot, not the host |

## Paired hosts

To pair a host means that you trust the whole host ([peers](peers.md)). Pairing alone allows no connection: a stream also needs the caller's
`network.remote` rule and the callee's `listen.from` rule.

- A paired host's helper confirms the end-to-end keys of its own VMs. If root there replaces these keys, root can read
  the connections to these VMs. Pair only hosts you control.
- A paired host's root reads everything its own VMs get, as on this host.
- A compromised daemon or router on either host carries only ciphertext for end-to-end streams. It can drop or delay
  streams but cannot make a certificate.
- The link between hosts is encrypted and authenticated, but its timing, volume and endpoints are visible to anyone on
  the path.
- If a paired host is later compromised, its key stays trusted until you remove it on every host
  (`scuro peer rm NAME`). There is no automatic revocation.

## What you rely on being correct

- **The image.** A signature proves who built it and that it was not changed. It does not prove the contents are safe
  ([images](images.md#signing-and-trust)).
- **Kernel publishers.** Authorize kernel keys separately from image keys in
  `/etc/scuro/kernel-keys`. A valid signature identifies the publisher and verifies the
  bytes. It does not guarantee that the kernel boots or is free of vulnerabilities.
  Preview a [kernel installation](kernel.md) with `scuro kernel install -dry-run KIND BUNDLE.tar`.
- **DNS.** Answers are not authenticated. The policy router refuses private, loopback, link-local and metadata addresses in
  every answer, and re-reads the host's networks every 30 seconds. For opaque rules the guest's own TLS check still
  applies.
- **Your own settings.** Every `off_insecure` and `-insecure-...` setting removes a protection on purpose and is logged
  as a warning at start.

## When something fails, it refuses

If Scuro cannot complete a check, it refuses the action. Scuro rejects a policy with an error completely, and applies no
part of it. A router decision with no matching rule, a bad name, a resolver error, a denied address or a failed dial is
refused. A missing, unsigned or mismatched image or volume does not start. A failed hardening step stops the workload
before it runs. Scuro also refuses a rollback record that it cannot read, a failed attestation and a vault whose boot changed. The root
helper never accepts an invalid reply as success.

These are the exceptions:

- `boot.tpm` left unset means "use a TPM if possible". With no `swtpm` the VM starts unmeasured, and the root helper logs why.
  Set `boot.tpm: required` to refuse instead.
- Scuro has no lowest allowed release for an image before its first start. If Scuro cannot save this release, it only
  prints a warning, unless the policy requires rollback protection.
- Without a usable host TPM, the daemon may store secrets in plaintext. Set
  `-require-secret-seal` to refuse this fallback. If an already sealed store is
  locked, the daemon still starts so you can [recover the store](secrets.md#when-the-store-is-locked).
  The secrets remain unavailable while it is locked.
- Scuro tries to keep keys out of the swap space and of core dumps, but it continues if the system refuses this.

### When a service dies

| What dies | What happens |
|---|---|
| The daemon (it hosts the policy router) | Open streams drop and VMs keep running. A restarted daemon reconnects to the VMs that still run. Their permissions do not change ([running VMs](running-vms.md#if-the-daemon-restarts)) |
| The root helper | All VMs stop, because systemd ends their QEMU processes too. Start them again |
| One VM's QEMU | Only that VM stops |

`install.sh` refuses to restart services while VMs run unless you pass `--force`.

### Switches that turn protection off

These settings use `off_insecure` or `-insecure-...`. Scuro keeps them off by default.
At startup, it logs a warning for each enabled setting. A policy can require a protection even if the host disables it.

| Switch | What it allows |
|---|---|
| `network.secure_channel: off_insecure`, daemon `-insecure-no-secure-channel` | Plain vsock to the policy router |
| `network.end_to_end: off_insecure` | The policy router can read VM-to-VM streams |
| `image.rollback_protection: off_insecure`, helper `-insecure-allow-image-rollback` | Older signed builds |
| `image.disk_verify: off_insecure` | Skip the hash check on an imported disk template |
| `gpu.vram_wipe: off_insecure`, helper `-insecure-no-vram-wipe` | The next user of the GPU can read the old data in its memory |
| `resources.scratch_encryption: off_insecure`, helper `-insecure-no-scratch-encryption` | A plain scratch disk |
| `resources.vault_seal: off_insecure` | An unencrypted vault |
| `boot.tpm: off_insecure`, helper `-insecure-no-vtpm` | No measured boot |
| helper `-insecure-no-qemu-sandbox` | QEMU without its namespaces |
| daemon `-insecure-no-vm-owners` | Any allowed user can manage any VM |
| daemon `-insecure-no-secret-seal` | Store secrets in plaintext files with mode `0600` even when the host TPM can seal them |

## Check the protections

| To check | Use |
|---|---|
| What a VM booted | `scuro attest NAME` ([boot trust](boot-trust.md)) |
| Security state of each VM | `scuro ps` |
| Host setup and firewall | `scuro doctor`, `scuro firewall ls` |
| Every image, as a start would check it | `scuro image ls` |
| Key exchange on a VM's secure channel | `scuro attest NAME` shows the `Key exchange` row after enrollment. `scuro report -json` shows the required group separately. |
| A package before installation | [Verify the signed download](release.md) |
| What is in the build | [Supply chain](supply-chain.md) |
