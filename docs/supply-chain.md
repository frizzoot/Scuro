# What Scuro is made of

Scuro uses the Go standard library. Reproducible builds let you compare build results from the same inputs. Generate a software bill of materials (SBOM) to see the components in the programs and images.

## The code

- The Scuro programs use the Go standard library and have no third-party Go module dependencies.
- Built with `make build`, with the toolchain pinned (`go1.27.5`). A different local Go
  downloads that toolchain on the first build, so the first build needs network unless you
  use `make GOTOOLCHAIN=local`.
- Static programs (no C code), built with `-trimpath`, so the same source gives the same
  bytes. The guest agent is static too.
- The dashboard's color themes are a table of color values taken from the Gogh collection
  (MIT or Apache-2.0). It is data only: no code and no download.

## Who built this copy

```
scuro version
scuro version -json
scuro-helper version -json
scuro-agent version -json
```

Each program reports its version, the full Git revision, whether the source was clean or
modified, the compiler and the SHA-256 of the executable. There are no timestamps or paths in
it. A copy built without `make` or outside Git reports unknown instead of guessing.

`scuro report` has a Builds table that compares the installed programs, the running daemon
and helper, and each running VM's guest agent, and flags a mix of builds. Guest agent
identities are reported by the guest and are not verified by attestation. Nothing here
contains secrets, keys, environment variables or command arguments.

## Lists of what is inside

```
make sbom
```

writes into `bin/`:

| File | Contents |
|---|---|
| `SBOM.txt` | Toolchain, module and build flags of each program |
| `SHA256SUMS` | Checksums of `scuro`, `scuro-helper` and `scuro-agent` |
| `sbom.cdx.json` | A [CycloneDX](https://cyclonedx.org/) list of the programs, the host tools and the exact packages inside the installed `debian` image |

It needs no root. A tool that is missing is marked as not installed, and a version that
cannot be read is never guessed. An image that is missing is an error. To list other
installed images, or only the programs and the host tools:

```
make sbom SBOM_FLAGS="-images base,workbench"
make sbom SBOM_FLAGS="-images none"
```

### Packages inside an image

Native dpkg images record installed packages (name, version, architecture, source
package and, when present, origin) in `/usr/lib/scuro/inventory.json`, inside the
read-only root that dm-verity protects. The Debian machine's bootstrap image records
the package inputs used to assemble it, including components for which only selected
files are included. The first-boot download plan is stored separately inside the
verified root. The signed manifest holds the inventory's hash.

The SBOM reader checks the image's signature and kernel, verifies the whole root with
`veritysetup`, and reads only that one file with `dump.erofs` (erofs-utils 1.8.6 or newer).
It never boots the image, mounts it or runs guest code. A failed check is an error, not an
empty list.

The inventory records package origin from package metadata. This metadata does not verify the download source.
The inventory marks copied files, application lockfiles, language packages, and imported or container images as unknown.
To add an inventory to an image that has none, rebuild it.

## What the host needs

| Need | Used for | Notes |
|---|---|---|
| x86-64 or 64-bit ARM Linux, `/dev/kvm`, cgroup v2 | Running VMs | The installer checks all three |
| `vhost_vsock` kernel module | The VM's only link to the host | The installer makes it load at boot |
| QEMU (`qemu-system-x86_64`, or `qemu-system-aarch64` on ARM) | Running VMs | Root must own QEMU in a system directory. Scuro checks it at every start. |
| systemd | Services, `scuro forward` | |
| nftables | The host firewall | Scuro uses its own `inet scuro` table |
| `mkfs.ext4` (e2fsprogs) | Scratch disks | |
| A nameserver in `/etc/resolv.conf` | The policy router's DNS | |
| `ssh` and `scp` | `scuro ssh`, `scuro cp` over SSH | Optional |
| `swtpm` | A virtual TPM per VM | Required for sealed vaults, including the default Debian machine. Other VMs can boot unmeasured if policy allows it. |
| `mkfs.erofs` (erofs-utils 1.7 or newer) | `scuro import-oci`, building images | Optional. The packages install it |
| `qemu-img` | Importing qcow2, vmdk, vhdx and vdi disks | Optional |
| OVMF firmware | Importing UEFI VMs | Optional. `scuro doctor` reports whether the host has it. |

Packages install programs in `/usr/bin` and `/usr/libexec/scuro`, and shared files in
`/usr/share/scuro`. Source installs use `/usr/local/bin`, `/usr/local/libexec/scuro` and
`/usr/local/share/scuro`. Both use a `scuro` system user,
`/etc/scuro`, `/var/lib/scuro`, `/var/lib/scuro-daemon`, `/var/log/scuro` and `/run/scuro*`.

Building native images from source requires `go`, `make`, `mkfs.erofs`,
`veritysetup`, `sudo` and a [guest kernel](kernel.md). For the Debian bootstrap
image you also need `debootstrap` and the Debian archive keyring. For native
workload images you need `mkosi` 25 or newer, or the
[isolated builder VM](images.md#build-with-the-isolated-builder-vm). Python 3 is used only by
development tools.
