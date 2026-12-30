# Native macOS engine feasibility

**Status — proposed, awaiting Apple Silicon tests.** Linux remains the supported
engine host. A macOS client controlling a Linux engine over SSH exercises a
different path. This record makes no claim of local macOS VM support.

## Boundaries in this change

The daemon uses `vsock.Host` for enrollment, router connections, service dials
and peer identity. Linux derives the CID from the accepted AF_VSOCK socket
and rejects unknown connection types. Router policy and channel negotiation
stay unchanged. The helper's QEMU launch setup and helper IPC peer credentials
live in Linux files. Disk space calculations use the platform's block units.

Check the shared subset from the repository root with

```sh
GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 go build \
  ./internal/{policy,proto,helperipc,vsock,vm,fit}
```

Use Bash for brace expansion. The complete CLI still pulls in Linux guest
agent code. Split client data types from guest and local daemon dependencies
before treating a Darwin CLI build as a release check. Keep missing local
operations unavailable on unsupported hosts. Never invent a peer UID or CID.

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
   policy before enabling another supervisor. Prototype a dedicated unprivileged
   service account with a privileged, separately managed pf anchor. Verify
   coverage for IPv4 and IPv6, host interfaces, loopback, private and link-local
   destinations, DNS and allowed public traffic from that account independently
   of router decisions. Check reload, rule removal and restart. Block startup
   or suspend service on loss of enforcement. If the host can bypass those
   rules, leave local execution disabled.
4. **Distribution.** Sign the virtualization process with Developer ID and
   the com.apple.security.virtualization entitlement. Test notarization,
   stapling, installation and launchd supervision on a clean machine. Verify
   IPC credentials, service ownership, upgrade and uninstall, including
   removal of only Scuro-owned firewall configuration.

Attach logs and pass/fail results for each probe before accepting this
decision. Cross-compilation alone cannot verify any of the four probes.
