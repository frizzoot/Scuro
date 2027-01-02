# Secure channels and VM-to-VM encryption

Scuro enables the secure channel between the guest agent and the policy router by default. The secure channel uses encryption and authenticates both ends.

With compatible policies, the guest agents also encrypt VM-to-VM streams end to end by default. The policy router can enforce routes without reading the content of an end-to-end stream.

Scuro requires TLS 1.3 and the `X25519MLKEM768` key exchange on authenticated
Scuro links. The group combines X25519 with the post-quantum ML-KEM-768
algorithm. Scuro uses ML-DSA-65 signatures to authenticate the handshakes.
The key exchange protects the session keys. The signatures prove the identity
of both ends.

Use images with the current guest agent. If an update changes a host's
peer identity, pair it again. Keep compatible boot files for sealed vaults
until you confirm that they unlock with the new boot.
See [When to rebuild](when-to-rebuild.md).


## The secure channel

When the secure channel is enabled, the guest agent and policy router use TLS 1.3 with ML-DSA-65 keys that both sides know. The channel covers outbound connections, `scuro forward`, `scuro ssh`, and `scuro cp`. It also carries the guest side of VM-to-VM routes (`NAME.scuro`).

**Why it is needed.** vsock tells the host which *VM* is on the far end, but not which *process* on the host. Without
the channel, any local user could reach any port inside a guest, skipping the policy router and its policy, or act as
the router while it does not run, and read or change the traffic of a guest.

**How it works.**

1. The root helper holds the policy router's private key in memory and signs the policy router's TLS handshakes.
   The daemon only ever holds the public half.
2. The root helper puts the policy router's public key on each guest's kernel command line. Only root on the host can set that, and
   the guest reads it before anything else runs.
3. The guest agent creates its key in memory and enrolls with the policy router. The router saves the first key
   that the VM presents and refuses a different one. An unprivileged native workload runs as another user and cannot
   read the key. Root inside a Debian machine or an imported Linux guest can access the guest agent's memory and use
   the existing key. The host still enforces the VM's policy.
4. Every stream after that is mutual TLS: the guest agent checks the policy router's key, and the policy router checks the guest agent's key for
   that VM. Routing decisions are still made by the policy router, from the policy.

The root helper signs only the exact input of a TLS 1.3 handshake and refuses anything else, so it cannot be asked to sign
data or certificates. If the root helper cannot be reached when the daemon starts, the daemon does not start. If it stops
later, new handshakes fail and no VM can connect. The key stays in the root helper, so a restarted daemon can reconnect
to running VMs ([running VMs](running-vms.md#if-the-daemon-restarts)).

A compromised daemon can still ask for signatures while it runs, so it can act as the policy router for that time. It cannot
keep the key afterward. Root on the host can read the root helper's memory. Certificates only carry the key (there is no CA,
no expiry and no name check). The handshake proves each side holds its private key.

Disk I/O, GPU device access, and guest memory use separate paths from the secure channel.

### Seeing it

`scuro ps -v` shows it as `Channel` on the line under each running VM. The SECURITY column of `scuro ps` includes channel warnings in its summary. JSON output uses the lowercase word in parentheses:

| Value | Meaning |
|---|---|
| `Secure` (`secure`) | The guest agent enrolled. The secure channel authenticates and encrypts every stream. |
| `Pending` (`waiting`) | Started but not enrolled yet. This is normal for the first second. If it stays, check the console and the guest agent version. |
| `Plaintext` (`plaintext`) | The secure channel is disabled. |
| `N/A` (`none`) | An imported VM without a guest agent has no channel to enroll. |

To see the negotiated group for an enrolled VM, run `scuro attest NAME`.
Read the `Key exchange` row. The `required_secure_channel_key_exchange`
field from `scuro report -json` describes the host requirement.

### Turning it off

Off is always labeled as insecure:

| Where | Setting | Effect |
|---|---|---|
| One VM | `"network": { "secure_channel": "off_insecure" }` | That VM runs without it |
| One VM | `"network": { "secure_channel": "required" }` | The VM will not start if the host has it off |
| Whole host | `scuro daemon -insecure-no-secure-channel` | Every VM runs without it, unless its policy requires it, in which case it will not start |

A VM without it prints `WARNING: secure channel is OFF` on its console.

## End-to-end encryption between VMs

When one VM calls another, for example `http://model-server.scuro:8000/`, the two guest agents encrypt the stream to each
other. The policy router still decides whether the route is allowed and can close it when a policy changes, but everything it
forwards is ciphertext. `scuro ps -v` shows it as `E2E` on the line under each running VM.

**How it works.**

1. When the root helper starts, it makes an ML-DSA-65 key that exists only in its own memory: the *peer CA*. The daemon and
   router never see it.
2. Each VM gets an identity at launch: a fresh key and a certificate carrying the VM's name, signed by the peer CA. They
   go to the VM on a small read-only disk that only that VM's QEMU user can read, and the file is deleted when the VM
   stops.
3. The guest agent loads the identity and keeps its key in locked memory. An unprivileged native workload
   cannot read it. Root in Debian or an imported Linux guest can access it. If end-to-end encryption is on
   and the disk is missing or invalid, the native workload does not start.
4. Every VM-to-VM stream opens a TLS 1.3 session from agent to agent, inside the stream that the policy router forwards. The caller
   checks that the other end holds a certificate for the name it asked for, and the callee checks that the caller's
   certificate names the VM the policy router says the stream is from.

The guest agents authenticate each other and protect the VM-to-VM data. The policy router can pass the stream but cannot read or change its contents.
TLS 1.3 uses temporary keys to protect recorded traffic. Each guest agent checks the identity of the other VM.
The kernel command line tells each guest agent whether it must encrypt the stream. When encryption is necessary, the guest agent rejects plaintext streams.

A VM-to-VM stream uses one layer of encryption between the guest agents
and a second layer on the secure channel when the policy enables it.

### What it does not hide

- **Metadata.** The policy router still sees which VMs talk, on which port, when and how much. It has to, to apply policy.
- **Host root.** Root can read guest memory. Only confidential-computing hardware (AMD SEV-SNP, Intel TDX) protects
  against a host that you cannot trust, and Scuro does not support it yet.
- **Who can be started.** Whoever controls the daemon can stop a VM and start another with the same name. That VM still
  has to boot a signed image, and other VMs accept its certificate for that name.
- **Credential swap.** The policy router cannot swap a credential inside these streams, so the calling VM's own agent does it
  before encryption ([secrets](secrets.md)).
- **`scuro forward`, `ssh` and `cp`.** These end on the host, so they use the secure channel only.

### Between paired hosts

A VM can call a VM on a [paired host](peers.md). The session is the same. The root helper of each host
signs the keys of its VMs, so neither router can read the stream. Certificates identify names and keys, not boot measurements or which
run of a VM it is. Both VMs need end-to-end on, or both `off_insecure`.

### Turning it off

| Where | Setting | Effect |
|---|---|---|
| One VM | `"network": { "end_to_end": "off_insecure" }` | That VM's VM-to-VM streams are readable by the policy router |
| One VM | `"network": { "end_to_end": "required" }` | Same as the default, written down so a later default cannot turn it off |

Both VMs must agree on `end_to_end` or the policy router refuses the route and
logs the mismatch. This setting is independent of the secure channel and takes
effect at startup. Rebuild images that predate end-to-end encryption with a
current guest agent. Setting `end_to_end` to `off_insecure` on both sides lets
the policy router read the stream.
