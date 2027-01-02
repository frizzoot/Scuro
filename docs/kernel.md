# Guest kernels

Native images use a signed `cpu` or `gpu` guest kernel. A CPU kernel is necessary. A GPU kernel is optional and must pass the same trust checks. These commands manage guest kernels. Imported VMs boot their own kernel.

## Install a signed release

Scuro installs a kernel only from a publisher that this host trusts for kernels. A key
that the host trusts for images is not valid for kernels. To trust a publisher:

1. Get its public key, and check the key in a second way, for example with a fingerprint
   from another source. The key file has an Ed25519 and an ML-DSA-65 public key.
2. Put the file in `/etc/scuro/kernel-keys`, with a name that ends in `.pub`. A line
   such as `scope cpu` in the file limits the key to CPU kernels.
3. Make sure that the file and its directories belong to root, that only root can change
   them, and that none of them is a symbolic link. Use mode 0755 for the directory and 0644
   for the key, so that other users can check kernels too. Keep private keys elsewhere.

To stop trusting a publisher, delete its `.pub` file and keep the directory. An upgrade
does not restore deleted keys, even the Scuro release key.

A valid signature shows who published a kernel. It does not show that the kernel starts on
your host, or which security faults it corrects. Read the release notes of the publisher
before you install it.

The release publisher's public key is in
[`packaging/keys`](../packaging/keys/README.md). The
[distribution packages](getting-started.md#quick-start-from-a-package) include the signed CPU
kernel. A new installation also adds the key of its publisher. The
[source installer](getting-started.md#quick-start-from-source) builds, signs and
selects your own CPU kernel instead.

When the host trusts the publisher, first preview the installation of its kernel
bundle:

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

`install -dry-run` checks the bundle and shows what the installation changes. It needs no
`sudo` and changes nothing. It shows these facts:

- the current release and the new one
- if the host trusts the publisher
- the images that need a rebuild. If Scuro cannot read all images, it says that the list is
  incomplete
- a warning if the new kernel has a lower Linux version than the current one, even if its
  release number is higher. Read the release notes in this case

The preview refuses the same bundles as the installation, for example an older release. The
installation does all checks again.

A kernel bundle is a tar file with a manifest, its signature, the kernel and its
configuration. Scuro checks the signature first. Then it compares the checksums, the
version, the architecture and the configuration with the manifest. For a GPU kernel, the
manifest also has the checksum of the certificate for the kernel modules. For a test, give
`verify` and `install` other directories with `-store DIR -keys DIR`. They must belong to root.

Scuro keeps each installed kernel in `/var/lib/scuro/kernels/KIND/generations/MANIFEST_SHA256/`
and does not change it later. The file `KIND/current.json` names the selected kernel.
CPU and GPU kernels have separate release numbers:

- Scuro refuses a release number that is lower than the highest one on this host, and a
  different kernel with the same number. This is also true after an interrupted
  installation, and after you delete the key of the publisher.
- You can install the same bundle again.
- If Scuro cannot read the kernels that were installed before, it installs nothing.

There is no command that goes back to an older kernel or deletes one. If an error says that
the selection possibly changed, run `scuro kernel ls` before you try again.

The [prebuilt CPU archive](getting-started.md#quick-start-from-the-archive) has the signed CPU kernel and
the Debian image. Its installer checks that the image uses the same kernel.

The source installer needs a verified CPU selection before it replaces programs
or changes services. On a host with none, it runs `scuro kernel build cpu`, trusts
your kernel key (`~/.config/scuro/kernel-signing.pub`, installed as
`/etc/scuro/kernel-keys/USER.pub`) and installs the bundle. To use a bundle you
already trust instead, give its path:
`SCURO_CPU_KERNEL_BUNDLE=/absolute/path/scuro-kernel-cpu.tar sh packaging/install.sh`.
`SCURO_GPU_KERNEL_BUNDLE` is optional. If the installation of the GPU kernel fails, the new
CPU kernel stays selected.

## Use a kernel from another machine

A source install needs a verified CPU selection or a trusted CPU bundle. If
another host already has a signed CPU kernel, pack it there and copy it with its
public key:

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

When you install the key, this host trusts all kernels that the key signs. So copy it
only from a machine you control or a publisher you have checked. The installer verifies the signature and all
hashes before it changes the host.

## Status and image updates

`scuro kernel ls [-json]` lists the selected kernels and the kernel of each installed
image. Each time, it checks the signatures of the selected kernels again, and shows their
release and the key ID of the publisher. A name that ends in `-scuro-cpu` or `-scuro-gpu`
does not show that a kernel is trusted. A kernel from `$SCURO_KERNEL` has the label
**Custom**.

`scuro doctor` reports an error if the CPU kernel is missing, or if a selected kernel fails
its check. A missing GPU kernel is not an error. `scuro report` and the dashboard, in
**Assets › Kernels**, show the same facts. The MCP tool `scuro_kernels` gives them to an AI
agent. It cannot install kernels or change which publishers are trusted.

`scuro kernel check` compares the versions with the current list of long-term kernels on
kernel.org. It sends no data about the host, and it installs nothing. For an image, Scuro
compares the version of its kernel with the selected kernel of the same kind, CPU or GPU.
These commands only show a status. When a VM starts, the root helper checks the signed
image itself.

Image specs use `"kernel": "cpu"` or `"kernel": "gpu"`. A build then uses the selected
signed kernel of this kind. If it is missing, the build stops, and does not use a file in
`~/scuro-kernel` instead. To use your own kernel file, give `-kernel PATH` or
`SCURO_KERNEL=PATH`.

The signature of a kernel bundle also protects the kernel configuration.
`scuro kernel verify -installed -json cpu` reports `kernel.erofs_zip` when the verified
configuration includes built-in EROFS decompressors. With older bundles that
lack compression support the field is absent. See [EROFS compression](images.md#erofs-compression).
In the same way, `kernel.programs` has `arm64` when the x86-64 CPU kernel can run programs for ARM with a translator.
This needs `CONFIG_BINFMT_MISC`. The kernel itself has no translator, and it uses one only in an image
[for ARM programs](images.md#programs-for-arm-on-an-x86-64-computer).

After you select a new kernel, new image builds use it. New VMs use it too if their policy
has `kernel` in `boot`. An installed image keeps its kernel until you build the image again.
A VM with an encrypted vault keeps its recorded kernel and driver. To change them, make a
backup, then run `scuro vault upgrade NAME`.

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
signing key, or examine the trust entry named in the error as root. Check which installed kernels and vaults need that publisher before
changing its trust entry.

Run the build as your normal user. Scuro uses its installed build script and kernel
configuration. If they are missing, it uses the ones in the checkout. Install curl, gpg, tar, xz, gcc, make, flex, bison,
bc, perl, pkg-config, sudo, the libelf and OpenSSL headers, and zstd. `images/kernel/check-config.sh` starts
with all options off and adds the options in the `.config` files of Scuro. It fails if the
kernel does not accept one of them.
`common.config` supplies the boot path, verity, scratch encryption, and hardening. `x86.config`
and `arm64.config` have the options of one architecture.
The script also turns on every protection against processor flaws, such as Spectre and
Meltdown, that Linux has on by default. The protections in its own list are required: the build
fails if one of them is off, or if a new Linux version has no option with that name. To see which
ones a VM uses, run this command in it:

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

Each build keeps its source, output, log and module-signing keys in a new directory,
`~/scuro-kernel/out/KIND-VERSION.ID/`. Scuro does not delete these directories. The file
`~/scuro-kernel/vmlinuz-KIND` changes only after a successful build, and
`~/scuro-kernel/out/latest-KIND` points to the newest build.

`kernel build` signs the bundle with your own key. A publisher can sign a tested build with
another private key, which must already exist. Replace `KERNEL_BUILD_DIR` with the build
output in `~/scuro-kernel/out/`:

```sh
scuro kernel pack -key /private/kernel-publisher.key -release 1 \
  cpu KERNEL_BUILD_DIR/arch/x86/boot/bzImage KERNEL_BUILD_DIR/.config > scuro-kernel-cpu.tar
# GPU also requires: -module-cert KERNEL_BUILD_DIR/certs/signing_key.x509
```

The command writes the tar file to its standard output. A GPU bundle has the public
certificate for the kernel modules, never the private key. The signature shows what the
publisher says about the kernel. It does not show that the kernel was really built with this
configuration. So a publisher must also test the configuration, the start, the modules and
the speed.
See [Kernel security updates](#kernel-security-updates) to check which advisories apply to your configuration.

## NVIDIA kernel and module pairing

`scuro gpu setup` builds the NVIDIA modules with the **source and the output of the same
GPU kernel build**, and with the NVIDIA version of the driver volume. To do this by hand, replace
`KERNEL_SOURCE_DIR` and `KERNEL_BUILD_DIR` with the directories that the build kept in
`~/scuro-kernel/out/`:

```sh
sh images/gpu/build-nvidia-modules.sh KERNEL_SOURCE_DIR NVIDIA_VERSION KERNEL_BUILD_DIR
```

The script signs the modules with the private key of that kernel build. It saves them in
`nvidia/NVIDIA_VERSION/KERNEL_SHA256/` in the build directory (`build/` in a checkout,
`~/.cache/scuro` otherwise). A record beside them has the driver version and the checksums
of the kernel, the certificate and the modules. An image build accepts only modules that
match this record. A complete directory is used again. The script does not overwrite an
incomplete one.

The guest kernel loads only modules with the correct signature. After the guest agent has
loaded the GPU modules, no other module can be loaded. Each GPU kernel needs its own
modules, signed with the private key of the same kernel build. So keep this key with the
build. A kernel bundle from a publisher does not have the key, and you cannot build modules
for it.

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
update the affected kernel, then rebuild the native images that use it. If a VM has an
encrypted vault, upgrade its vault too.
[Upgrading](upgrade.md) · [When to rebuild](when-to-rebuild.md) · [Vault boot changes](storage.md#upgrade-a-vault-for-a-new-image-or-settings)
