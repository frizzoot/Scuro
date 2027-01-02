# Making a release

This page is for the maintainer. Users verify and install a release with
[docs/release.md](../../docs/release.md) and [docs/getting-started.md](../../docs/getting-started.md).

A CPU release has seven content assets for x86-64, listed with their SHA-256 in
`SHA256SUMS` and signed in `SHA256SUMS.sig` and `SHA256SUMS.sshsig`:

| Asset | Made by |
|---|---|
| `scuro-cpu-x86_64.tar.gz` | `tools/release/package-release.sh` |
| `scuro_….deb`, `scuro-….rpm`, `scuro-….pkg.tar.zst` (one each) | `tools/release/build-packages.sh` |
| `linux-KVERSION-scuro-cpu-source.tar.xz` | The kernel.org source tarball the CPU kernel was built from, renamed |
| `scuro-kernel-cpu-KVERSION.config` | The `.config` of that kernel build |
| `scuro-release-materials.tar.gz` | The maintainer: provenance, the [SBOM](#list-the-components), third-party notices, and source or source-delivery instructions for the kernel and the guest packages |

`KVERSION` is the Linux version of the CPU kernel, such as `6.18.60`.

A release can also have the files for 64-bit ARM, in the same signed list: `scuro-cpu-arm64.tar.gz`,
`scuro-kernel-cpu-KVERSION-arm64.config` and the packages of the formats that were tested on an ARM
computer (`_arm64.deb`, `.aarch64.rpm`, `-aarch64.pkg.tar.zst`). When both kernels have the same Linux
version, they share the source tarball. See [64-bit ARM](#64-bit-arm).

## Keys (once)

Use three separate hybrid (Ed25519 and ML-DSA-65) keys: the kernel publisher
(scope `cpu gpu`), the image publisher (scope `debian`) and the release
checksums. Make each pair offline, in its own directory, with
`scuro image keygen -dir DIR`, and back up the private halves off the machine.

The public halves go in `packaging/keys` as `kernel-publisher.pub`,
`image-publisher.pub` and `release-publisher.pub` on the release branch
([packaging/keys/README.md](../../packaging/keys/README.md)). Sign the source tag
with a separate SSH maintainer key. Publish that public key and its fingerprint in
"Release signing key" on Scuro.io (`#guides-key`). The guides send readers there.

## Before a release candidate

Every item passes on the release revision, or the candidate is not built.

1. `make check` (format, vet, unit tests, race tests, shell syntax). CI runs the same.
2. `shellcheck -x` on every tracked `*.sh`, and `govulncheck ./...` with network access.
3. Two builds of the programs from clean checkouts give the same SHA-256.
4. Every relative link in `docs/` and `README.md` resolves.
5. `scuro help` and every `-h` fit 80 columns (part of `make check`).
6. On the reference host, run `sh tools/check/hardware-check.sh -install -backup -host` as the normal
   user on a host with Python 3. It installs from the checkout and starts a Debian VM under an
   unused name. It checks ssh, both copy directions, a live policy change (one destination
   refused, then opened, then refused again), the vault across a restart, and a vault backup
   and restore. It runs `scuro uninstall -check`, then uses the recorded identities to remove its
   VM definition and vault. If the check cannot confirm an identity, it leaves the resource
   in place for inspection. Run `scuro uninstall` afterwards on a host you can spare.
   Before the uninstall, run `sh tools/check/project-check.sh`. It checks the project commands on
   policy files and on saved VMs that it never starts, then removes what it made.
   After a build of the `workbench` image with the isolated builder, run
   `python3 tools/check/image-updates.py workbench images/workbench/policy.json`. It compares each
   package of the image with the main, updates and security archives of its snapshot, and prints how
   long the VM takes to stop.
7. On a fresh GPU host with the package installed, run `scuro gpu setup`, then
   `sh tools/check/hardware-check.sh -gpu` over SSH (add `-card ADDR` when the host has several cards).
   The desktop on that card stops, so log out of it first. The check
   hands that one card over, starts the `debian-gpu` machine on it, runs `nvidia-smi`, stops
   it and gives the same card back. On a package install the removal check is a dry run of
   the package manager instead of `scuro uninstall -check`. Confirm by hand that the helper
   refuses a GPU start with a selection that cannot verify.
8. Use disposable vault data to check a CPU or RAM change, first initialization after an interrupted start, explicit reuse after removing the VM definition, an interrupted key upgrade, recovery of a missing boot record, and a verified backup restored on a second host. Read the expected files after each recovery or restore.
9. For each earlier public release, install its package on a test host without vaults. Then run
   `sh tools/check/upgrade-check.sh PACKAGE` as the normal user, with the package of the candidate.
   It makes a Debian VM with two files and a backup of its vault, installs the package, upgrades
   the kernel, the image and the vault, and reads the files after each step. Then it does the same
   with the restored backup. Use a new host for each release.

## Steps

1. Put the release version in `VERSION`, remove "(in development)" from its heading in
   `CHANGELOG.md`, and put its tag in the commands of the guides. `go test ./docs` finds a
   guide with another tag. Build the [release archive](#build-the-release-archive) from this
   clean revision.
2. Install the archive on a fresh KVM host and run the first-run check: install,
   the Debian machine's first start, ssh login and a clean stop. Write the result
   as `result.json` ([schema below](#first-run-evidence)).
3. Build the [packages](#build-the-packages) from that archive twice, from clean
   checkouts of the same revision in independent build environments. Both
   `SHA256SUMS` files must be identical (`diff A/SHA256SUMS B/SHA256SUMS`); do not
   publish if they differ.
4. Put the seven assets in a clean upload directory. Sign on the maintainer's
   machine with the first-run result:

   ```sh
   sh tools/release/sign-release.sh sign-qualified UPLOAD_DIR RELEASE_KEY result.json
   ```

   With files for ARM, give the results of both architectures, in any order. The signer
   refuses unless each result passed, the archives and kernel configs are the ones that
   were tested, and the directory holds exactly the assets of these results.
   Then sign the same list with the SSH key that signs the tags. This adds
   `SHA256SUMS.sshsig`, which users can check with `ssh-keygen` alone:

   ```sh
   sh tools/release/sign-release.sh sign-ssh UPLOAD_DIR TAG_SIGNING_KEY
   ```

5. Check it as a user would, with only the published public keys:

   ```sh
   sh tools/release/sign-release.sh verify UPLOAD_DIR packaging/keys/release-publisher.pub
   sh tools/release/sign-release.sh verify-ssh UPLOAD_DIR ALLOWED_SIGNERS
   ```

   `ALLOWED_SIGNERS` holds one line, `frizzoot` followed by the public tag-signing key.

6. Install the signed packages on fresh Ubuntu, Debian, Fedora and Arch hosts. Run doctor, start the Debian VM, log in over SSH, test the two network decisions, stop, and restart. Stop the VM and remove Scuro with the package manager. Use `scuro uninstall -check` and `scuro uninstall` for the source and standalone routes.
   Also install the packages over the previous release on a host with a saved VM. `scuro upgrade` must take the new
   kernel and the new image, and the VM must start and still have its files.
   Then tag the revision, make a draft release
   from the tag, download its assets, verify them, publish, and verify the download
   again while signed out.
7. On `main`, add the kernel and the image of the release to `published.txt`. Take the numbers and the
   SHA-256 of each `manifest.json` from the published archive, not from the build directory. Put the next
   version with `-dev` in `VERSION`, such as `v0.1.0-alpha.3-dev`, and add its heading with
   "(in development)" to `CHANGELOG.md`.

## First-run evidence

`sign-qualified` reads one JSON object for each architecture. Other fields are allowed and ignored:

| Field | Value |
|---|---|
| `architecture` | `"amd64"` or `"arm64"`: the computer of this test |
| `result` | `"pass"` |
| `official_release` | `true`: the archive was built with the release publisher keys |
| `first_run` | `true`: a fresh host, nothing installed before |
| `resumed_from` | `null`: the run was not resumed after a failure |
| `kernel` | The CPU kernel's release string, `KVERSION-scuro-cpu` |
| `archive_sha256` | SHA-256 of the archive that was installed |
| `kernel_config_sha256` | SHA-256 of the kernel config asset |
| `packages` | The file name and SHA-256 of each package that was installed and passed the check. ARM needs it, and the release has only these ARM packages. For x86-64 it is optional |

For example:

```json
{
  "architecture": "amd64",
  "result": "pass",
  "official_release": true,
  "first_run": true,
  "resumed_from": null,
  "kernel": "6.18.60-scuro-cpu",
  "archive_sha256": "…64 hex digits…",
  "kernel_config_sha256": "…64 hex digits…"
}
```

Keep `result.json` with the release records. Record for each tested host the
distribution, the package digest, `scuro version` and `scuro kernel ls`.
`tools/check/hardware-check.sh` writes the host, kernel, Scuro version, kernel ls and the
pass counts to `report.txt` in its work directory. Keep that file with the records.

## Build the release archive

Start from the release checkout with the qualified CPU kernel selected. The
builder needs Go, make, debootstrap, the Debian archive keyring, erofs-utils with
`dump.erofs --cat`, veritysetup and sudo.

For a compressed release, verify that the selected kernel includes `lz4` and
`zstd` in `bin/scuro kernel verify -installed -json cpu`. Run the build with
erofs-utils that supports the requested compressor. The build log should report
`Using EROFS compression with lz4hc` for the default. Record the kernel and image
sizes per architecture and boot the resulting image before packaging.

The kernel and the image have signed [release numbers](#release-numbers) of their own. Read
[`published.txt`](published.txt) at the time of the build, and put the next number of each for
`KERNEL_RELEASE` and `IMAGE_RELEASE`. `KERNEL` and `CONFIG` are the `bzImage` and the `.config` of
the qualified build, which must also be the selected kernel.

1. Build the programs and pack the kernel:

   ```sh
   make build &&
   bin/scuro kernel pack -key /path/to/kernel-publisher.key -release KERNEL_RELEASE \
     cpu KERNEL CONFIG > build/qualified-cpu.tar
   ```

2. Build the image, then sign it with its number:

   ```sh
   bin/scuro build -y -no-install -no-policy -kernel cpu \
     -key /path/to/image-publisher.key debian &&
   bin/scuro image sign -key /path/to/image-publisher.key -release IMAGE_RELEASE \
     -name debian -dir build/images/debian
   ```

   `scuro build` also signs the image, with a number that it counts itself. The second command
   replaces that number. Do not use `scuro build -release` for it: that option selects the Debian
   release, such as `trixie`.

3. Package exactly these files:

   ```sh
   sh tools/release/package-release.sh build/qualified-cpu.tar \
     build/images/debian build/scuro-cpu-x86_64.tar.gz
   ```

`SCURO_RELEASE_KERNEL_PUB` and `SCURO_RELEASE_IMAGE_PUB` name the public keys if
they are not in `packaging/keys`. The packer checks both signatures and that the
Debian image holds the agent and workload of this checkout, then prints the
archive's size and SHA-256. It warns above 50 MB.

### Release numbers

A host takes a kernel or an image only when its release number is higher than the one it has, and the same
publisher signed it. The number has nothing to do with the version of Scuro. `scuro build` counts from the images on
the build machine, so a clean machine starts at 1 again. Then no host would get the new image.

[`published.txt`](published.txt) has the numbers of each published release. The archive builder refuses a number that
is not higher, unless it is the same kernel or image as before. When a new candidate has other content, give it a new
number. After v0.1.0-alpha.1, a changed kernel needs at least 2 and a changed image at least 5.

Each release in the list has a line for its kernel and one for its image, also when one of them did not change. The
archive builder refuses a list with a missing or contradictory line. For a test build with test keys,
`SCURO_RELEASE_NUMBERS=FILE` names another list. If that list has no release, it must have the line `none`.

## Build the packages

```sh
sh tools/release/build-packages.sh build/scuro-cpu-x86_64.tar.gz build/packages
```

The packages trust the publisher keys in `packaging/keys`. `SCURO_PKG_KERNEL_PUB` and
`SCURO_PKG_IMAGE_PUB` name other public key files.

The build machine needs Python 3, Go, make, `veritysetup`, `dump.erofs` and
[nfpm](https://nfpm.goreleaser.com). Use the same nfpm version for both builds:
`go install github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.43.0`. The builder compiles the
programs from the checkout, which must have no changes. It takes only the signed kernel
and image from the archive, and checks both signatures.
`SOURCE_DATE_EPOCH` fixes file times, so equal inputs give equal packages.

## 64-bit ARM

Build the compressed ARM image on an ARM64 release host with the qualified signed CPU kernel selected.
The kernel can still be compiled and packed on a separate x86-64 signing machine. On Debian or Ubuntu,
a cross-build needs `qemu-user-static` (`qemu-user-binfmt` on newer versions) and
`gcc-aarch64-linux-gnu`. Use a checkout of its own, because `bin` and `build` hold one architecture.
For an uncompressed cross-build, keep using `-kernel KERNEL -compress none` and leave the
signing host's kernel selection alone.

1. Build the kernel. `KERNEL` and `CONFIG` below are then `arch/arm64/boot/Image.gz` and `.config` in the directory that
   `~/scuro-kernel/out/latest-cpu-arm64` names:

   ```sh
   sh images/kernel/build-kernel.sh cpu --arch arm64
   ```

2. Build the programs, then pack the kernel. If you pack on a separate signing machine, transfer
   the signed bundle to the ARM64 release host before selecting it. Keep `GOARCH=arm64`
   for each step:

   ```sh
   export GOARCH=arm64 &&
   make build &&
   bin/scuro kernel pack -key /path/to/kernel-publisher.key \
     -release KERNEL_RELEASE cpu KERNEL CONFIG > build/qualified-cpu.tar
   ```

   On the ARM64 release host:

   ```sh
   export GOARCH=arm64 &&
   make build &&
   sudo bin/scuro kernel install cpu build/qualified-cpu.tar &&
   bin/scuro build -y -no-install -no-policy -kernel cpu \
     -key /path/to/image-publisher.key debian &&
   bin/scuro image sign -key /path/to/image-publisher.key \
     -release IMAGE_RELEASE -name debian -dir build/images/debian
   ```

3. Build the archive and the packages:

   ```sh
   sh tools/release/package-release.sh build/qualified-cpu.tar \
     build/images/debian build/scuro-cpu-arm64.tar.gz &&
   sh tools/release/build-packages.sh build/scuro-cpu-arm64.tar.gz build/packages
   ```

The ARM kernel and image have [release numbers](#release-numbers) of their own, on lines of `published.txt` that end
in `arm64`. A host never takes the files of the other architecture, whatever their numbers are.

Test the archive and each package on a real ARM computer, with the check of
[Before a release candidate](#before-a-release-candidate) and an upgrade from the previous version. Only the formats
that passed go into `packages` of the ARM result, into the upload directory and into the guides.

## List the components

Run this in the checkout that built the release archive. It lists the packages of the
Debian image in `build/images`, which must verify with the image publisher key:

```sh
mkdir build/sbom-keys && cp packaging/keys/image-publisher.pub build/sbom-keys/ &&
make sbom SBOM_FLAGS="-image-dir build/images -image-keys build/sbom-keys -local-builds"
```

Put `bin/sbom.cdx.json` in the release materials. Without `SBOM_FLAGS`, `make sbom` reads
the image that is installed on the host, which can be another build.

## Other tools here

| Tool | Use |
|---|---|
| `check-numbers.sh` | Refuses a kernel or image whose release number is not new (run by `package-release.sh`) |
| `arch.sh` | The architecture of the release that the two builders make |
| `build-stamp.sh` | Build provenance for the programs' build ID (run by `make`) |
| `extract-package-payload.py` | Reads the fixed payload files out of a release archive (run by `build-packages.sh`) |
| `stage-licenses.sh` | Copies the license texts into a package or archive |
| `sbom/` | `make sbom`: the CycloneDX list of programs, host tools and image packages ([use](#list-the-components)) |
