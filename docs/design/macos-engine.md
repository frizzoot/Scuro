# Native macOS engine feasibility

**Status — proposed, awaiting Apple Silicon tests.** Linux remains the supported
engine host. A macOS client controlling a Linux engine over SSH exercises a
different path. This record makes no claim of local macOS VM support.

## Boundaries in this change

The daemon uses `vsock.Host` for enrollment, router connections, service dials
and peer identity. Linux derives the CID from the accepted AF_VSOCK socket
and rejects unknown connection types. Router policy and channel negotiation
stay unchanged. What needs Linux is in files that end in `_linux.go`: the guest
agent, the launch of a program of a VM, guest sockets, and the account at the
other end of a local socket. The files for other systems refuse with
`errors.ErrUnsupported`. Never invent a peer UID or CID.

All packages compile for Apple Silicon. Run

```sh
make mac
```

On a Mac, it also runs the tests of the packages that a client shares with a host.
The programs on the host read the workload file of an image with
`internal/workload`, so they no longer contain the guest agent.

`scuro` on a Mac does only what touches no host: `scuro version`, `scuro help`,
`scuro completion` and `scuro policy check`. Each other command says that it
needs a Linux host, and `scuro version -json` lists no capabilities. There is no
release of Scuro for a Mac.

## The prototype

[tools/mac](../../tools/mac/README.md) has a prototype and the tests for a Mac,
with the expected results. `scuro-vz` is a small Swift program that starts one
VM with the Virtualization framework. It gets the kernel, the command line and
the disks from the program that started it. It makes no decisions of its own. That program
checks the signed image as the helper does and runs the router of Scuro.

- **One process for each VM.** It can then run in the App Sandbox without the
  right to use a network. The VM has no network device.
- **Connections are passed as descriptors.** The framework gives all guests the
  same CID, so the CID cannot identify a VM. Scuro uses the `scuro-vz` process
  that passed the connection: each process has one VM. Scuro never uses an
  identity that the guest sends. The rest of Scuro sees a normal `vsock.Host`. Router policy, enrollment and the secure channel are unchanged.
- **The kernel is the signed one, unpacked.** The framework does not take a
  compressed ARM64 kernel. The tests first use this kernel without a change. It
  has no driver for the console of the framework, so it prints nothing there. If
  it does not start, a second kernel with `CONFIG_VIRTIO_CONSOLE` can show the
  reason. The results of the second kernel are recorded separately.

Checked without a VM, on macOS 26 on Apple Silicon at GitHub: `scuro-vz`
compiles, the sandbox refuses its connections, a configuration with mistakes
gets a clear error, and descriptors arrive. macOS can lose a passed connection
when the sender closes its own too early, so `scuro-vz` keeps it until the other
side confirms it. Checked with real VMs on Linux, with QEMU in place of the
framework: all tests of the exchange, each at least once on a slow emulated
computer. **No VM has run with Apple's framework yet.**

## Decisions to validate before a backend

1. **Boot and lifecycle.** Use a signed prototype on Apple Silicon. Record the
   macOS and SDK versions and digests of the released ARM64 CPU kernel, agent
   and EROFS image. Try the unpacked, otherwise unchanged kernel and command
   line with VZLinuxBootLoader, read-only virtio block root, a separate writable
   scratch disk, virtio console and VZVirtioSocketDevice. Attach zero network
   adapters. Capture configuration validation, serial output, root mount, agent
   enrollment and a command round trip. Test pause, resume, stop, forced
   termination and cleanup after a failed boot. Record any required kernel or
   page-size changes as a separate configuration. Only then define a shared
   runner covering these operations and Linux QEMU supervision.
2. **Identity and vaults.** Bind each socket device to its host-owned VM
   instance and invalidate the binding on stop. Test concurrent guests and stale
   connections after restart. Vaults stay unavailable, see
   [below](#vaults-and-image-builds).
3. **Egress and supervision.** Keep Linux nftables, sandbox and systemd
   enforcement intact. Separate installation and readiness checks from shared
   policy before enabling another supervisor. Run the virtualization process in
   the App Sandbox without a network entitlement. Run the router as a dedicated
   unprivileged service, with a Network Extension content filter as the second
   layer. Do not use `pf` outside the lab: Apple does not support it in
   [distributed
   products](https://developer.apple.com/documentation/technotes/tn3165-packet-filter-is-not-api).
   Verify coverage for IPv4 and IPv6, host interfaces, loopback, private and
   link-local destinations, DNS and allowed public traffic independently of
   router decisions. Check reload, removal of the filter and restart. Block
   startup or suspend service on loss of enforcement. If the host can bypass the
   filter, leave local execution disabled.
4. **Distribution.** Sign the virtualization process with Developer ID and the
   com.apple.security.virtualization entitlement. Test notarization, stapling,
   installation and launchd supervision on a clean machine. Verify IPC
   credentials, service ownership, upgrade and uninstall, including removal of
   only the Scuro-owned filter.

Attach logs and pass/fail results for each probe before accepting this
decision. Cross-compilation alone cannot verify any of the four probes.

## Vaults and image builds

**Decision — proposed.** VMs of the Virtualization framework get no vault, no
virtual TPM and no image builds. Somebody who needs them on a Mac uses Linux in
a VM there, if the [tests for it](../../tools/mac/README.md#2-linux-in-a-vm)
pass, or a Linux host.

A [vault](../storage.md#vaults) opens only when the VM starts the expected
kernel and image. The virtual TPM of the VM measures the start, and releases the
key only if the measurement is the expected one. The framework has no virtual
TPM for Linux guests. Three solutions were compared:

| | Framework, with a key in the Keychain or the Secure Enclave | QEMU with Apple's hypervisor and `swtpm` | Linux in a VM |
|---|---|---|---|
| Measurement | None in the guest. Only the program on the Mac says what it started, so `scuro attest` is not possible | The same as on Linux | The same as on Linux |
| Who releases the key | The program on the Mac, after it checked the image. macOS can limit the key to a program with a certain signature | The virtual TPM | The virtual TPM |
| Somebody puts an old copy of the files back | Scuro does not notice old data in a vault, as on Linux. The record of the lowest allowed image release is a file, so an old copy of it is not noticed either | The same as on Linux | The disk of the Linux VM contains the vaults, the TPMs and all records. An old copy of this disk puts all of them back to their old state, and Scuro does not notice it |
| Move to another computer | The backup format can be used, but a restore must protect the key in another way. This is new work, from Linux to a Mac and back | The same backup | The same backup. It must be stored outside the Linux VM |
| Recovery | With a recovery key only | The same as on Linux | The same as on Linux, if the Linux VM starts. Without it, from a backup |
| What is missing | A new kind of protection with its own review. It must have another name than a sealed vault | A way to connect to the guest: `vhost-vsock` is a part of Linux. QEMU can use [`vhost-user` devices on a Mac](https://patchew.org/QEMU/20240528103543.145412-1-sgarzare@redhat.com), but nothing found shows vsock with it. Scuro must also supply and update QEMU and `swtpm`, because a Mac has no packages of its own for them | An M3 or newer, and an answer to who updates and repairs the Linux VM |

The results of this decision:

1. A policy with a vault or with `"boot": {"tpm": "required"}` is refused before
   the start. The error names what is missing. Scuro never uses `off_insecure`
   or a key in the Keychain in its place.
2. If the policy does not ask for a TPM, the VM starts, its TPM is shown as
   `Unavailable`, and `scuro attest` fails, as on a Linux host without `swtpm`.
3. Images that install their system in a vault, such as `debian`, do not run
   there. The image builder is a VM with such an image, so a Mac builds no
   images. They come from a release or a Linux host for the same processor, with
   their signature.
4. Linux in a VM uses the same design for vaults as a Linux host. It is the first
   choice for vaults on a Mac.
5. QEMU on the Mac is the second choice. Look at it again if Linux in a VM fails
   its tests, or if vaults are necessary on an M1 or M2, and only after a test
   with vsock.
6. A key in the Keychain can be examined for a later release.
