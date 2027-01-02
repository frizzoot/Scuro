# Measured boot and attestation

The host can provide a virtual TPM with `swtpm`. Before a native workload starts, the guest agent records boot measurements in the virtual TPM. Run `scuro attest NAME` to verify a fresh TPM quote and compare the measurements with the signed image.

```
scuro attest base
```

It prints the measurements, then confirms two things:

- **Verified the TPM quote.** The record is fresh (a new random nonce every time), signed by this VM's own TPM key, and the
  TPM's register matches the record entry by entry.
- **Verified the root filesystem and kernel.** The dm-verity root hash and kernel hash in the record are the
  ones in the signed manifest of the image build that the VM started. After an image update, a VM that still
  runs is compared with the earlier build. When the policy sets `boot.kernel`, the kernel must be a signed
  `cpu` or `gpu` kernel of the host.

[`scuro attest -json NAME`](cli.md#using-scuro-in-scripts) reports the result in separate `quote`, `image` and `host` fields.

The `policy` row is the hash of the policy the policy router holds for the VM right now. It names the rules, so you
can compare two VMs or check that a VM uses a policy file. The TPM did not sign it, and `policy apply` changes
it.

## What is measured

Scuro records boot measurements in TPM register **PCR 15**, in the order below.
[Vault sealing](storage.md#vaults) uses a separate register, **PCR 14**.

| Entry | Covers |
|---|---|
| `kernel-cmdline` | The whole kernel command line: root hashes of the image and every volume, the policy router's key, the kernel's hash, scratch and TPM settings |
| `agent-sha256` | The guest agent (PID 1) |
| `workload-sha256` | `/etc/scuro/workload.json`, what the VM runs |
| `workload-start` | The point at which the guest agent started the workload |

A TPM register can only be extended, never set or reset without a reboot, and the TPM's signing key only signs data the
TPM produced itself. So even root inside the guest cannot change the record of the boot later. Root can
add entries, and `scuro attest` then reports them. Attestation needs the [secure channel](channels.md), because the
guest agent sends the TPM's key to the policy router with the channel key, and the router saves both.

## Switches

| Where | Setting | Effect |
|---|---|---|
| Policy | `"boot": {"tpm": "required"}` | Refuse to start without a virtual TPM. The guest refuses to run if it cannot measure |
| Policy | `"boot": {"tpm": "off_insecure"}` | No TPM for this VM |
| Policy | left out | A TPM when the host has `swtpm` and the VM has a secure channel. Otherwise, the VM starts without measurements. The root helper logs the reason. |
| Helper | `-insecure-no-vtpm` | No TPM for any VM whose policy does not require one |
| Build | `-require-tpm`, `-insecure-no-tpm` | Write those settings into the policy |

`scuro ps -v` shows `TPM` on the line under each running VM: `Measured` means that the attestation key enrolled,
`Pending` means that enrollment is in progress, and `Unavailable` means that the VM has no usable virtual TPM. The SECURITY column of `scuro ps` includes TPM warnings in its summary. Run `scuro attest` to verify the quote and the image.

## What it needs

- Install `swtpm` on the host. Run `scuro doctor` to check for it. On Ubuntu and
  Debian, both the distribution packages and `packaging/install.sh` add Scuro's
  run directories to the local AppArmor rules in `/etc/apparmor.d/local/usr.bin.swtpm`
  between `# BEGIN scuro` and `# END scuro`.
- Guest kernel options `CONFIG_TCG_TPM` and `CONFIG_TCG_TIS`, already in Scuro's kernels.
- Scuro starts one `swtpm` process per VM in its cgroup and sandbox. Usually, each boot starts with a new TPM.
  For a sealed vault, Scuro keeps the TPM state with the vault because that TPM controls the key.
  See [Vaults](storage.md#vaults).
- Measured boot adds a few milliseconds to the start of a VM. It uses no time after the start.

## Cryptographic scope

The image and kernel signatures verify the publisher and the boot
artifacts. The TPM quote reports boot measurements. Scuro's hybrid
artifact signatures and ML-DSA-65 channel authentication are separate
from the TPM's quote signature.
See [Post-quantum protections](security.md#post-quantum-protections).

## Limits

- The host runs the TPM, so attestation verifies recorded boot measurements. Later writes to a running guest or its Debian vault are outside the quote. It does not
  prove the host is honest. That needs confidential-computing hardware, which Scuro does not support yet.
- The TPM devices (`/dev/tpm*`) belong to guest root. An unprivileged native workload cannot use them.
  Root in a [Debian machine](debian.md) can use them, but cannot rewrite the boot measurements already recorded.
- Guest firmware Secure Boot is not used: with QEMU's direct kernel boot, Scuro checks the kernel against the
  signed manifest instead.
