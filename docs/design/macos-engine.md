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
`scuro completion` and `scuro policy check`. Each other command says that it needs a
Linux host, and `scuro version -json` lists no capabilities. There is no release
of Scuro for a Mac.

## Decisions to validate before a backend

1. **Boot and lifecycle.** Use a signed prototype on Apple Silicon. Record the
   macOS and SDK versions and digests of the released ARM64 CPU kernel, agent
   and EROFS image. Try the unchanged kernel and command line with
   VZLinuxBootLoader, read-only virtio block root, a separate writable scratch
   disk, virtio console and VZVirtioSocketDevice. Attach zero network adapters.
   Capture configuration validation, serial output, root mount, agent
   enrollment and a command round trip. Test pause, resume, stop, forced
   termination and cleanup after a failed boot. Record any required kernel
   or page-size changes as a separate configuration. Only then define a
   shared runner covering these operations and Linux QEMU supervision.
2. **Identity and vaults.** Bind each socket device to its host-owned VM
   instance and invalidate the binding on stop. Test concurrent guests and
   stale connections after restart. Keep TPM-dependent vault operations
   unavailable in a first experimental profile. Keychain or Secure Enclave
   wrapping alone cannot establish Linux guest PCR measurements. A QEMU/HVF
   plus swtpm experiment would also need a working guest transport without
   Linux vhost-vsock. Require separate review before changing vault guarantees.
3. **Egress and supervision.** Keep Linux nftables, sandbox and systemd
   enforcement intact. Separate installation and readiness checks from shared
   policy before enabling another supervisor. Run the virtualization process
   in the App Sandbox without a network entitlement. Run the router as a
   dedicated unprivileged service, with a Network Extension content filter as
   the second layer. Do not use `pf` outside the lab: Apple does not support it in
   [distributed products](https://developer.apple.com/documentation/technotes/tn3165-packet-filter-is-not-api).
   Verify coverage for IPv4 and IPv6, host interfaces, loopback, private and
   link-local destinations, DNS and allowed public traffic independently of
   router decisions. Check reload, removal of the filter and restart. Block
   startup or suspend service on loss of enforcement. If the host can bypass
   the filter, leave local execution disabled.
4. **Distribution.** Sign the virtualization process with Developer ID and
   the com.apple.security.virtualization entitlement. Test notarization,
   stapling, installation and launchd supervision on a clean machine. Verify
   IPC credentials, service ownership, upgrade and uninstall, including
   removal of only the Scuro-owned filter.

Attach logs and pass/fail results for each probe before accepting this
decision. Cross-compilation alone cannot verify any of the four probes.
