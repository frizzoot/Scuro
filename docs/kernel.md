# Guest kernels

Native images use a signed `cpu` or `gpu` guest kernel. A CPU kernel is necessary. A GPU kernel is optional and must pass the same trust checks. These commands manage guest kernels. Imported VMs boot their own kernel.

## Install a signed release

Kernel publisher trust is separate from image signing, kernel.org source trust,
and the GPU build's module-signing key. The administrator must obtain and check a
publisher's public key independently before putting it in
`/etc/scuro/kernel-keys/*.pub`. Files and all their parent directories must be
root-owned, without group/other write access or symlinks. Use the Scuro hybrid public key format. It includes Ed25519 and ML-DSA-65
public keys. An optional `scope cpu gpu` line limits it to those kinds. Image signatures cannot pass as kernel release signatures.
Use 0755 for these dedicated public-key directories and 0644 for public keys, so
ordinary users can verify status, previews and builds. Keep private keys elsewhere.
To stop trusting a publisher, delete its `.pub` file and keep the folder. An upgrade
does not restore deleted keys, even the Scuro release key.
No image signing key is trusted implicitly. A trusted signature establishes who
published these bytes. It does not establish boot qualification or which CVEs the
release fixes. Use the publisher's release notes to decide whether to adopt it.

The release publisher's public key is in
[`packaging/keys`](../packaging/keys/README.md). The
[distribution packages](getting-started.md#quick-start-from-a-package) are designed to carry
the signed CPU bundle and seed publisher trust on a fresh install. The
[source installer](getting-started.md#quick-start-from-source) builds, signs and
selects your own CPU kernel instead.

With a deliberately trusted publisher key and its release bundle, first preview the
install:

```sh
scuro kernel install -dry-run cpu scuro-kernel-cpu.tar
```

Check the release, the publisher and the images that need a rebuild. When they are what
you expect, install the kernel:

```sh
sudo scuro kernel install cpu scuro-kernel-cpu.tar
scuro kernel verify -installed cpu
scuro kernel ls
# Optional, with the corresponding GPU bundle:
sudo scuro kernel install gpu scuro-kernel-gpu.tar
```

`scuro kernel install` reads a signed bundle from a file or standard input. Use `-json` for schema version 1 results.
Run `scuro kernel ls` to see versions, releases and trust status. Use `scuro kernel ls -details`
for publisher IDs, full hashes and paths. If the CPU kernel is missing, install a signed release. The GPU kernel is optional.

`install -dry-run` authenticates the bundle and previews the change without sudo
or store writes. It shows the selected/replacement releases, whether the publisher
is trusted, and which images would need rebuilding. A lower Linux version than the
current verified one is called out for release-note review, even when the publisher
has assigned a higher release number. It refuses rollback, release conflicts and
uncertain state using the same admission rules as installation. The eventual
install repeats the checks under its lock. A preview is not durable authorization.
An incomplete image inventory is identified rather than treated as no impact.

`-store DIR -keys DIR` selects isolated administrator-owned
paths for `verify` and `install`. Standard builds use the default store.
Verification reads a raw tar with a size limit. It accepts only the expected regular files.
It checks the signature for the kernel kind before it reads the manifest.
It verifies the payload hashes, kernel version, architecture, and minimum configuration requirements.
The manifest binds kind, architecture, version, release number, kernel/config
hashes and (GPU only) the public module certificate hash.

Installation retains immutable generations under
`/var/lib/scuro/kernels/KIND/generations/MANIFEST_SHA256/` and atomically selects
one with `KIND/current.json`. It rechecks trust immediately before selection.
Release numbers increase independently for CPU and GPU. A lower number or a
different artifact at the same number is refused. An exact retry is allowed.
Retained generations preserve the release floor even after an interrupted
activation or publisher-key revocation. A damaged or uncertain floor refuses
installation. There is no automatic rollback or generation-removal command.
If an error says selection may have changed, inspect status before retrying.

The [prebuilt CPU archive](getting-started.md#quick-start-from-the-archive) carries the signed CPU kernel and
Debian image together. It checks that the kernel bytes in both match.

The source installer needs a verified CPU selection before it replaces programs
or changes services. On a host with none, it runs `scuro kernel build cpu`, trusts
your kernel key (`~/.config/scuro/kernel-signing.pub`, installed as
`/etc/scuro/kernel-keys/USER.pub`) and installs the bundle. To use a bundle you
already trust instead, give its path:
`SCURO_CPU_KERNEL_BUNDLE=/absolute/path/scuro-kernel-cpu.tar sh packaging/install.sh`.
`SCURO_GPU_KERNEL_BUNDLE` is optional. A completed CPU selection is retained if a
later GPU selection fails.

## Use a kernel from another machine

A source install needs a verified CPU selection or a trusted CPU bundle. If
another host already has one selected, package it from its selected generation
and carry it with its public key:

```sh
# On the host that has the kernel
g=$(python3 -c "import json;print(json.load(open('/var/lib/scuro/kernels/cpu/current.json'))['manifest_sha256'])")
mkdir -p ~/kernel-export
tar -C /var/lib/scuro/kernels/cpu/generations/$g -cf ~/kernel-export/scuro-kernel-cpu.tar manifest.json manifest.sig vmlinuz config
cp /etc/scuro/kernel-keys/*.pub ~/kernel-export/

# On the new host, after copying kernel-export over
sudo install -d -m 0755 /etc/scuro /etc/scuro/kernel-keys
sudo install -m 0644 ~/kernel-export/*.pub /etc/scuro/kernel-keys/
SCURO_CPU_KERNEL_BUNDLE=$HOME/kernel-export/scuro-kernel-cpu.tar sh packaging/install.sh
```

Installing the key is the trust decision: copy it only from a machine you control
or a publisher you have checked. The installer verifies the signature and all
hashes before it changes the host.

## Status and image updates

`scuro kernel ls [-json]` verifies the selected releases on every read and
lists each installed image's kernel. A name ending in `-scuro-cpu` or `-scuro-gpu`
is not proof of trust. Managed selections include their release and publisher
key ID. An explicit `$SCURO_KERNEL` override is labeled **Custom**. Missing CPU
or an unverifiable selected kernel fails `scuro doctor`. Missing GPU alone does
not. The dashboard also revalidates signatures and keys rather than caching trust.
The inventory report includes the trust and status of each guest kernel. In the dashboard,
its row opens Assets › Kernels. Shell completion includes the commands that verify, preview
and install kernels.
Read-only MCP `scuro_kernels` offers the same structured status to agents.
It does not grant authority to install kernels or change publisher trust.

`scuro kernel check` compares versions with kernel.org's current long-term list.
It is an advisory source check, not the signed release channel. It sends no host
inventory to kernel.org. Image status checks the actual embedded kernel hash
against its manifest, then compares versions only within the same CPU/GPU family.
This status view is advisory. The root helper's signed-image verification remains the
launch authorization boundary.

Image specs use `"kernel": "cpu"` or `"kernel": "gpu"`. Builds resolve that
selection to an immutable verified generation. An explicit `-kernel PATH` or
`SCURO_KERNEL=PATH` selects a custom kernel. There is no automatic fallback to
`~/scuro-kernel` when a signed default is missing.

The signed bundle already covers the hash of the final kernel configuration.
`scuro kernel verify -installed -json cpu` reports `kernel.erofs_zip` when the verified
configuration includes built-in EROFS decompressors. With older bundles that
lack compression support the field is absent. See [EROFS compression](images.md#erofs-compression).

Selecting a new kernel changes future image builds and the default for new machines
that request a managed kernel. An existing sealed vault keeps its recorded kernel
and driver. Rebuild an image to change its embedded kernel. Use
`scuro vault upgrade NAME` to let its vault open with the new versions, with a backup
for recovery after the new key is committed. The image release floor is managed
separately from the kernel.

## Build your own kernel

```sh
scuro kernel build -install gpu        # newest Linux 6.18, verified kernel.org source; trust and select it
scuro kernel build cpu 6.18.63         # an explicit source version, signed but not installed
```

Without a version, `kernel build` takes the newest release of Linux 6.18, the long-term
series that Scuro is tested with. Give a version to try another series.

`kernel build` compiles as you, not root, and signs the result with your kernel key
(`~/.config/scuro/kernel-signing.key`, made on first use) into
`~/scuro-kernel/scuro-kernel-KIND.tar`. The release number is one above the host's
current one. `-install` trusts your key on this host as
`/etc/scuro/kernel-keys/USER.pub` and selects the new kernel. It asks for sudo before the
build starts, to trust the key, and again at the end, to select the kernel. If nobody is at the
terminal when the build ends, run `sudo scuro kernel install KIND ~/scuro-kernel/scuro-kernel-KIND.tar`.
Back up the key: a kernel signed by a different key needs that key trusted too.

Before compiling, `kernel build -install` and `gpu setup` check the existing
trusted key for your user. If the key differs, restore the matching local
signing key or ask the administrator to review the trust entry named in the
error. Check which installed kernels and vaults need that publisher before
changing its trust entry.

Build as the source owner. The installed root-owned script/configuration is used
first, with a checkout fallback. Install curl, gpg, tar, xz, gcc, make, flex, bison,
bc, perl, pkg-config, sudo, the libelf and OpenSSL headers, and zstd. `images/kernel/check-config.sh` merges
`allnoconfig` plus the fragments and fails if Kconfig drops a requested option.
`common.config` supplies the boot path, verity, scratch encryption, and hardening. `x86.config`
and `arm64.config` have the options of one architecture.
The script also turns on every protection against processor flaws, such as Spectre and
Meltdown, that Linux has on by default. The protections in its own list are required: the build
fails if one of them is off, or if a new Linux version has no option with that name. The kernels
of v0.1.0-alpha.1 do not have these protections. To see which ones a VM uses, run this command in it:

```sh
grep . /sys/devices/system/cpu/vulnerabilities/*
```

`linux-7.config` has the options that Linux 7 renamed or removed.
The CPU kernel disables modules and supports XFS, Btrfs, GPT, and MSDOS partitions. The GPU kernel requires signed modules.

To start a finished kernel in an emulated VM, with a verified root disk and a virtual TPM,
run this command in a checkout. It needs QEMU, swtpm, erofs-utils and veritysetup, but no KVM:

```sh
SCURO_BOOT_KERNEL=~/scuro-kernel/vmlinuz-cpu go test -run TestKernelStarts -v ./internal/vm
```

To verify a compression-enabled kernel, run the same boot test with
`SCURO_BOOT_COMPRESS=lz4` and with `SCURO_BOOT_COMPRESS=zstd`. Use erofs-utils
with both compressors. The test boots and reads the verified EROFS root in
the guest on each run.

Every build retains its source, output, log and module-signing keys in a new
`~/scuro-kernel/out/KIND-VERSION.ID/` directory. The convenience file
`~/scuro-kernel/vmlinuz-KIND` changes only after success, and its previous bytes
stay in place. `~/scuro-kernel/out/latest-KIND` points to the newest build.
Existing `out/gpu` keys and older generations are never removed.

`kernel build` packs with your own key. A publisher can instead package an already
qualified build with an **explicit existing** private key (never generated by `pack`). `KERNEL_BUILD_DIR` and `KERNEL_SOURCE_DIR` are the build output and source
that the build retained under `~/scuro-kernel/out/`:

```sh
scuro kernel pack -key /private/kernel-publisher.key -release 1 \
  cpu KERNEL_BUILD_DIR/arch/x86/boot/bzImage KERNEL_BUILD_DIR/.config > scuro-kernel-cpu.tar
# GPU also requires: -module-cert KERNEL_BUILD_DIR/certs/signing_key.x509
```

The command snapshots the inputs before signing and writes only the tar to stdout.
GPU bundles carry the public DER certificate, never the private module-signing key.
A signature authenticates the publisher's configuration/build assertions. It does
not independently prove that configuration was used to compile the binary.
Publishers still need configuration, boot, module-loading and performance tests.
See [Kernel security updates](#kernel-security-updates) to check which advisories apply to your configuration.

## NVIDIA kernel and module pairing

`scuro gpu setup` builds modules against the **exact retained source and output**
of the GPU kernel it just built, with the NVIDIA version of the driver volume. By hand:

```sh
sh images/gpu/build-nvidia-modules.sh KERNEL_SOURCE_DIR NVIDIA_VERSION KERNEL_BUILD_DIR
```

The script signs modules with that build's private key and retains results under
`nvidia/NVIDIA_VERSION/KERNEL_SHA256/` in the build folder (`build/` in a checkout,
`~/.cache/scuro` otherwise), with a receipt binding kernel, public certificate,
driver version and module hashes. A complete generation is reused; an unfinished
one is never overwritten. Managed GPU image builds require a matching receipt
and exact module hashes. The old shared version-only cache cannot satisfy this
check. The receipt is local build evidence, not remote attestation. The kernel
itself enforces module signatures, and the guest agent disables further module loading
after loading the GPU modules. Keep the private key with its original build.
A new signed GPU kernel still needs modules built with its matching signing key.
Public bundles alone do not supply this build/signing environment.

## Refresh a signature

A publisher can use the following command to sign a reviewed kernel
generation with a new hybrid key. Use the unpacked generation directory.

```sh
scuro kernel refresh-signature -key kernel-signing.key cpu reviewed-cpu
```

This replaces `reviewed-cpu/manifest.sig` in place. The manifest bytes and release number
stay the same. The host must trust the new public key before it accepts the signature.
Create a new CPU bundle from the reviewed files, then verify it.

```sh
tar -C reviewed-cpu -cf scuro-kernel-cpu.tar manifest.json manifest.sig vmlinuz config &&
scuro kernel verify cpu scuro-kernel-cpu.tar
```

## Kernel security updates

Run `scuro kernel ls -details` to identify the selected CPU and GPU
kernels. Check the publisher's release notes against the vulnerability
records for that Linux version. `scuro upgrade` updates the kernels, the
images that use them and the VMs, in the correct order. To do the steps by hand,
update the affected kernel, then rebuild native images that use it. Follow the
vault upgrade procedure before changing the boot of a sealed vault.
[Upgrading](upgrade.md) · [When to rebuild](when-to-rebuild.md) · [Vault boot changes](storage.md#upgrade-a-vault-for-a-new-image-or-settings)
