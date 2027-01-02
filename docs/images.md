# Images

A native image contains a read-only root filesystem, the guest agent, and the files and programs for the guest. Its manifest identifies the guest kernel. Scuro checks the image signature before startup. The host must trust the signing key.

This page covers building, signing, updating, moving and cleaning up images. To bring in a
VM or container you already have, see [importing](import.md).

## Build an image

```sh
scuro build                      # asks for what is missing
scuro build NAME                 # builds images/NAME/spec.json
scuro build -y NAME              # asks nothing; uses the spec and defaults
scuro build -dry-run NAME        # checks the inputs and builds nothing
```

In a terminal and without a name, `scuro build` asks a question for each setting. It offers the
choices that it finds: saved specs, installed images, kernels, NVIDIA versions and workload files.
At the end it shows a summary and the same command with options, and asks before it builds.

Outside a source checkout, a build needs `mkfs.erofs`, `veritysetup` and `sudo`, and runs in an
[isolated builder VM](#build-with-the-isolated-builder-vm). In a source checkout, it also needs
`make`, `go` and `mkosi`. Add `-backend builder` there to use the builder VM in place of mkosi.
The debian image uses `debootstrap` and the Debian archive keyring in place of mkosi.

### Discover and preview recipes

Every installation has the Base and Workbench recipes, their workload and
policy files, and pinned Debian package defaults: in `/usr/share/scuro` from a
package, and in `/usr/local/share/scuro` from the source or the release archive.
Preview and build them from any directory outside a source checkout. Base makes one
web request and powers off. It shows that an image works on this host.

```sh
scuro build -list -json
scuro build -dry-run -json base
scuro build -dry-run -json workbench
```

The JSON commands use `schema_version: 1`. `scuro version -json` lists this function as
`image.build.json`. The list gives names and descriptions. A preview reports
the backend, the archive date, the requested packages, the workload, the policy, the kernel and
if the signing key is ready. The installed recipes have `backend: "builder"` and
`backend_available: true`. `scuro version -json` lists this function as
`image.build.builder`. Some builds need a source checkout, such as a build with a custom kernel.
Their preview has `backend_available: false`. A source
checkout previews its own recipes and can run its build commands.

`packages` lists the requested packages. The build adds the packages that they depend on.
`compression` is the compression that the selected guest kernel can read. The preview warns
when the kernel does not support the requested one. `policy_preview.action`
is `write` for a policy that the build writes, `reuse` for an existing policy, `template`
for the policy of the recipe, which the build writes only with `-y`, or `none`. Add `-y` to
the preview to see the policy of a build with `-y`. Use `signing.trusted_for_name` to check
if the host already trusts your key for this name.

JSON previews do not ask questions, build or write settings. They reject `-save`,
`-download-only` and `-i`.

### Build with the isolated builder VM

```sh
scuro build -dry-run -json workbench
scuro build -y workbench
scuro build -backend builder -y workbench
```

Portable recipes can build inside a fresh, disposable Debian VM instead of
running `mkosi` on the host. This is the default outside a source checkout. In a
source checkout, select it with `-backend builder`.

Portable recipes use Debian main, the signed CPU kernel, and one of the
shipped `base` or `workbench` workloads. A recipe can use the short workload
name or its shipped relative path. Host files and trees, arbitrary workload
paths, custom kernels, and an unpinned archive are refused. Previewing reports
`builder_source`, `builder_security_source` (for a Debian release with security
updates) and `builder_policy`, and reports a missing or unverifiable
CPU kernel as a warning.

Each build starts a new disposable VM (`scuro-builder-...`) from the installed
`debian` image with a fresh encrypted vault, measured boot, and a required
secure guest channel. It permits read-only HTTPS to `deb.debian.org` and
`snapshot.debian.org` only. It has no SSH access, no routes to other VMs and no GPU. The policy
options of the command are for the new image and do not change the builder VM.

Inside the builder VM, `mmdebstrap` assembles the pinned Debian packages,
including the updates and security updates of the release up to the same date, and
sends the archive to the host. The host does not trust this archive. It checks the
size limits, removes setuid bits and special files, and saves the list of packages.
Then it adds the verified `scuro-agent` and `workload.json` of the host, builds the
EROFS and dm-verity image, signs it with the local key, and installs it through
`scuro-helper`. When the build finishes or is interrupted with
Ctrl-C, Scuro stops the builder VM and deletes its disposable vault.

A builder VM can start a `debian` image that no other VM has used yet. This does
not count as the first use of that release, so a VM whose vault still needs the
older one can start during and after the build. A builder VM starts only once.

Before installing, enroll your local signing key for the image name with
`scuro image key-status -name NAME` and `scuro image trust-local -scope NAME`
(or add `-no-install` to build the image without installing it).

### Programs for ARM on an x86-64 computer

An image can have Debian packages for 64-bit ARM (arm64) and still run on an x86-64 host. Use it to build or test
software for an ARM computer, such as a Raspberry Pi. This is experimental.

```sh
scuro image trust-local -scope workbench-arm64
scuro build -y -arch arm64 workbench
scuro create -start -from workbench-arm64 "ARM Lab"
scuro exec arm-lab uname -m      # prints aarch64
```

To test a program of your own, copy it into the VM and start it there:

```sh
scuro cp my-program arm-lab:/scratch/
scuro exec arm-lab /scratch/my-program
```

The name of the image ends with `-arm64`, so it does not replace the usual Workbench. `-name` gives it another name. In a
spec, the field is `"architecture": "arm64"`. The saved recipe also has this field, so `scuro upgrade` builds the image
again with ARM programs.

The VM works like every other VM: its kernel and guest agent are for x86-64, and it uses KVM. Only the programs in the image
are for ARM. The kernel of the VM runs each of them with a translator, `qemu-aarch64` from the Debian package `qemu-user`. The
builder VM downloads this package from the same archive as the other packages. The image contains only this one program from
it. The host needs no other package, and it never runs a program of the image.

Scuro checks the translator as it does the rest of the image:

- The signed manifest has `"programs": "arm64"`. An older version of Scuro refuses the image, and so does an ARM host.
- The host checks that the translator is a static x86-64 program, and writes its SHA-256 into the image.
- At each start, the guest agent compares the translator with this SHA-256 before the first program runs. If they are
  different, or if the kernel cannot use the translator, the VM stops and its log gives the reason.
- `scuro image ls`, `scuro ps -json` and the dashboard show the processor of the programs, and the package list of the
  image has `qemu-user` with its version.

Both the signed CPU kernel of the host and the kernel of the installed `debian` image must be from v0.1.0-alpha.5 or
later. `scuro kernel verify -installed cpu` then has the line **Translation**.

**Limits**

- It is slow. In a test, calculations in C took about 2 times as long as programs for x86-64, and Python 5 to 12 times.
  The build takes longer too. For more speed, use [an ARM computer](getting-started.md#arm-computers) as the host.
- It is not an ARM computer. `uname -r` shows the x86-64 kernel of the VM. To test an ARM kernel, its
  modules or how a computer starts, [emulate a complete ARM computer](recipes.md#5-test-an-arm-kernel-in-an-emulated-computer).
- Debuggers such as `gdb` and `strace` do not work with these programs. Programs cannot use `io_uring`.
- Programs see a processor of the type Neoverse N1, because newer functions of ARM processors are slow to translate. To
  test them, set `QEMU_CPU=max` for your program.
- Only images from the isolated builder can have ARM programs. The Debian machine, GPU images and imported images cannot.

### The saved recipe of an image

When the isolated builder installs an image, Scuro saves its recipe: the Debian release and
the archive date, all packages, the workload, and the kernel and guest agent of the image. With
the recipe, [`scuro upgrade -image`](upgrade.md#image-rebuild) can build the same image
again later.

```sh
scuro image recipe show workbench
scuro image recipe forget workbench
```

Scuro always saves the recipe of its own images, such as Workbench. For an image of your own,
with another name, other packages or your own build file, add `-remember`:

```sh
scuro build -name analysis-tools -workload workbench -package python3-numpy -remember
```

`-no-remember` saves nothing. A build that fails, `-dry-run` and `-no-install` never save a
recipe.

A recipe belongs to one build of the image, and Scuro signs it with the key that signed the
image. `show` prints a warning if another build has replaced that image, or if the recipe was
changed after the build. The recipes are in `~/.local/state/scuro/recipes`, and only your account
can read them. They contain no credentials and no files of this host. `forget` deletes the recipe
and does not change the image or its VMs.

### EROFS compression

`scuro build` prefers LZ4HC compression when the selected signed guest kernel
supports LZ4 and the host's `mkfs.erofs` lists LZ4HC. Use `-compress zstd`
to request Zstandard, or `-compress none` to build an uncompressed image.

Scuro reads the signed configuration of the kernel for this. If the kernel is
from Alpha 3, if you use a custom `-kernel FILE`, or if the host tool does not
have the compressor, Scuro shows the reason and builds an uncompressed image.
A new kernel does not change existing images and encrypted vaults until you
upgrade them. See [Changing the kernel for a vault](kernel.md).

### The spec

An image is described by a **spec**: a strict JSON file in `images/NAME/spec.json`.
Unknown fields are errors. Every field is also a flag, and flags replace a spec's single
values and add to its lists. Relative paths in a spec start at the top of the Scuro checkout.

Each image has one directory in the checkout:

| File | What it is |
|---|---|
| `images/NAME/spec.json` | How to build the image |
| `images/NAME/policy.json` | The policy that comes with it. The installer and the packages install the `debian` one |
| `images/NAME/workload.json` | The program the VM runs at start |
| `images/NAME/tree/` | Files copied into the image or the system |

`images/debian/policy-gpu.json` is the `debian-gpu` policy that `scuro gpu setup` writes.
The parts all images share are in `images/mkosi/` (the package build), `images/kernel/`
(the guest kernels) and `images/gpu/` (the NVIDIA modules and driver volume).

A spec has one of two shapes. The image itself holds the software in `packages` and `trees`,
for a workload that starts the same every time. With `system`, the image holds only the
agent and installer tools, and each machine installs `system.packages` and `system.tree`
into its own vault on its first start, for a machine you log in to and change:

| | Software in the image | Software in the vault (`system`) |
|---|---|---|
| Example | `workbench` | `debian` |
| Packages | `packages` | `system.packages` |
| Files | `trees`, `files` | `system.tree` |
| The root file system | Read-only, the same at each start | The machine's own, kept in its vault |
| Updates | Build and sign the image again | `apt` in the machine. Rebuild for a new agent or kernel |

The table maps each build field to its command-line option.

| Field | Flag | Meaning |
|---|---|---|
| `name` | `-name` | Image name |
| `kernel` | `-kernel` | `cpu` or `gpu` for the selected signed kernel, or the path of your own `vmlinuz` ([kernels](kernel.md)) |
| `architecture` | `-arch` | Processor of the programs: `arm64` or `amd64`. The default is the processor of the host. See [Programs for ARM](#programs-for-arm-on-an-x86-64-computer) |
| `release` | `-release` | Debian release, such as `trixie` |
| `snapshot` | `-snapshot` | Package archive date (`YYYYMMDDTHHMMSSZ`), replacing the pinned one in `images/mkosi/mkosi.conf` |
| `packages` | `-package` (repeat) | Extra packages |
| `repos` | `-repo` (repeat) | Extra Debian components, such as `non-free` (added by itself with `nvidia`) |
| `nvidia` | `-nvidia` | NVIDIA driver version: user space, modules and test tools |
| `workload` | `-workload` | File installed as the program the VM runs at start |
| `files` | `-file SRC:DEST[:SHA256]` | A program copied in. A wrong checksum stops the build |
| `trees` | `-tree` | A directory copied over the image root. A file in it replaces the file or link with the same path in the image. A directory where the image has a link, such as `bin`, stops the build: use `usr/bin` |
| `login_home` | `-login` | Give the workload user this home and a login shell |
| `system` | (spec only) | A Debian system the machine installs into its vault on its first start (`packages`, `tree`). See [The Debian machine](debian.md). |
| `needs` | (spec only) | Required resources. For both disks use `{"vault": true, "scratch": true}`. Scuro adds the vault and software sources for a `system` image, host SSH access if it includes `openssh-server`, and scratch for `writable_paths`. |

Scuro selects the build kernel in this order.

1. Use `-kernel` if given. Otherwise keep a custom kernel path in the spec.
2. If the spec has `cpu`, `gpu` or no kernel, use the file in `SCURO_KERNEL` if this variable is set.
3. Use `cpu` or `gpu` from the spec. The default is `cpu`, or `gpu` with `-nvidia`.

If the signed kernel is missing, the build stops. Scuro does not use a kernel in your home directory instead.

Paths may use `~/`, `${VAR}` and `${VAR:-default}`. Other switches: `-no-install` (build
without installing), `-unpinned` or `SCURO_UNPINNED=1` (use the live package archive, which is not
reproducible), `-root DIR` and `-key FILE`.

An image with a `system`, such as `debian`, downloads its packages several at a time and keeps them in
`build/debian-packages`. The next build downloads only what changed. Every build checks each package against
the archive's signed index again. `-download-only` fetches the packages without building the image and without `sudo`.
You can delete the directory at any time.

### A policy comes with it

A VM cannot run without a [policy](policy.md), so `scuro build` also makes one. After the
image questions it asks whether to create a policy, copy an existing one or skip. It asks
for CPU cores, memory, the GPU, the internet hosts the VM may reach, the VMs it may call and
the ports it serves. Anything not granted is denied. The policy is checked, shown in the
summary and written to `~/.config/scuro/policies/NAME.json` once the build succeeds.
An existing file is replaced only if you agree. Then `scuro create -from NAME LABEL` makes a VM from it.
With `-y`, a build of `base`, `debian` or `workbench` uses the policy that Scuro has for it,
also when `-name` gives the image another name. The flags below change that policy. Later
builds use the policy that exists.

The summary of a build ends with the command that repeats it without questions, for the same
image and the same policy.

Any of these flags makes a policy without questions:

| Flag | Meaning |
|---|---|
| `-policy-from X` | Start from policy X (an installed name or a file). |
| `-vcpus N`, `-memory MIB`, `-scratch MIB` | Resources. |
| `-insecure-plain-scratch` | Do not encrypt the scratch disk (insecure). |
| `-gpu-card CARD` | Select one GPU by PCI address or use `auto`. |
| `-gpu-device ADDR` | Specify one PCI function. Repeat for each function. |
| `-allow-read HOST:PORT[,PORT]` | An internet host it may read from: GET, HEAD and OPTIONS only (repeat). |
| `-allow-full HOST:PORT[,PORT]` | An internet host or address range it may fully connect to (repeat). |
| `-route NAME:PORT` | Another VM it may call (repeat). |
| `-listen PORT:WHO[,WHO]` | A port that the VM serves. Use `host` for this host. Repeat as necessary. |
| `-volume NAME[:MOUNT]` | A read-only data volume (repeat). |
| `-no-policy` | Do not ask about a policy and do not write one. |

Use one GPU selection flag type. The card or device list you specify replaces the GPU selection in a policy template. With `-nvidia` and a detected NVIDIA GPU, the default for a new policy is `-gpu-card auto`. See [GPUs](gpu.md).

### Debian inside

Every image is Debian inside, whatever the host runs. Packages come from one pinned
snapshot of `snapshot.debian.org` (set in `images/mkosi/mkosi.conf`), so the same inputs
give the same image. To move to newer packages, change `Snapshot=` and `SourceDateEpoch=`
there together and rebuild.

Some builds need inputs prepared first: `scuro gpu setup` builds the guest GPU modules, and
`images/build-volume.sh` builds a read-only data volume (for example, a model).

## Optional images

`debian` is the default image and the only one the packages install. The packages and the checkout
also carry these specs as optional extras. Each builds with `scuro build NAME`. In a checkout, that
needs `mkosi` 25 or newer, or `-backend builder`.

| Spec | What it is | Policy |
| --- | --- | --- |
| `base` | The smallest image: fetches one web page and powers off. A quick check of a new host | `images/base/policy.json` |
| `workbench` | Python, git, curl, nano and other tools, idle until stopped, for `scuro exec`, a shell with `scuro exec -tty` and AI agents | `images/workbench/policy.json` |

## Signing and trust

The root helper starts a VM only from an image whose manifest is signed by a key it trusts. The
manifest has the SHA-256 of the kernel and the dm-verity root hash of the root filesystem, so
one signature protects both. The manifest also records image requirements (see `needs` above).
If a policy omits a vault or scratch disk that the image requires, the root helper blocks startup.
The terminal dashboard adds missing requirements when you configure a new VM. Someone who can write to the images directory
but does not hold your private key cannot make the host boot their image.

### Keys

| File | Where | Who sees it |
|---|---|---|
| `image-signing.key` | `~/.config/scuro/` (mode 0600) | Only you |
| `image-signing.pub` | `~/.config/scuro/` | Anyone |
| `NAME.pub` | `/etc/scuro/image-keys/` (root-owned) | The host, re-read on every VM start |

The archive installer makes your key pair and installs the public key. After a package
installation, the host trusts the key of the Scuro releases for `debian`. **Back up `image-signing.key`.**
If one file is missing or the pair does not match, restore the original pair. If the private
key is lost or may have leaked, [replace the key](#replace-your-signing-key).

### Trust your local signing key

Before building or importing an image, check the name you plan to use. Run these commands
as your regular user. To prepare `workbench`, start with a read-only check.

```sh
scuro image key-status -name workbench
```

If the result says `ready`, skip the rest. If both files are missing, run
`scuro image keygen`. When you have both files, preview the change.

```sh
scuro image trust-local -scope workbench -dry-run
```

Check the key ID, the `scope` line, the keys that are already trusted for these names, and
the path of the file. After the change, **the whole host** trusts your key for images and
read-only volumes with these names. Do not use the name of a Scuro image such as `debian`.
If the preview is correct, install the key and check it.

```sh
scuro image trust-local -scope workbench
scuro image trust-local -scope workbench -check
```

Give one `-scope` per name, for example `-scope workbench -scope base`. A quoted prefix like
`-scope 'local-*'` includes future names beginning with `local-`. An empty scope or `*` is
refused. `-key PUBFILE` selects another copy of your public key. It must match your private
key. If it has its own `scope` line, you can use only names in that scope. The command
refuses a key that is only for volumes.

The command asks for confirmation in a terminal and uses `sudo` to create
`/etc/scuro/image-keys/local-<user>.pub`. If you need more names later, run the command
again with the new names. Scuro adds them to the file and keeps the earlier names. It never
replaces a file with another key.

The same key can be in more than one file. The host then trusts it for the names in all of
these files together. If one file has the key without a `scope` line, a second file with a
`scope` line does not limit it. If the host already trusts the key for all names that you
give, the command changes nothing. `-dry-run` and `-check` never change anything. `-check`
fails if the key pair is not complete, or if the host does not trust it for every name.

For automation, `scuro image key-status -json -name workbench` exits 0 for a completed
query. The key is ready if `state` is `ready`. `trusted_for_name` shows if the host trusts your
private key for this name, also if your public key file is missing. `next_command` has the next
command. It is empty if no command is necessary, or if a person must correct a problem first. The
query fails if the directory `/etc/scuro/image-keys` is missing, cannot be read or can be changed
by other users. The installation of an image also checks the image itself and its release number.

### Replace your signing key

Replace your signing key when one of these is true:

- You lost the private key.
- The private key may have leaked, so another person may have a copy of it. Examples are a stolen
  computer, or a backup that other people can read.

It is not enough to make a new key with `scuro image keygen`, because the host still trusts the old key.
If you then remove that trust, the images that the old key signed no longer start. Use
`scuro image replace-key`, which signs those images with the new key and then removes the trust.

First list what the old key signed on this host:

```sh
scuro image replace-key -dry-run
```

The list shows the files that trust the old key, the images, the older builds that vaults need, and the
volumes. A person with a copy of your private key can sign images too. If you do not recognize an item,
remove it before you continue. Then replace the key:

```sh
scuro image replace-key
```

The command makes a new key pair and signs every item in the list with it. The host then trusts the
new key for the same image names, and no longer trusts the old key. The images, their release numbers
and the vaults do not change. Running VMs are not affected.

While the command runs, the host trusts both keys. If the command stops before it is complete, run it
again. If another image of the old key is installed after the list is made, the command stops and asks
you to run it again.

**Back up the new private key.** Scuro keeps the files of the old key in the same directory, as
`image-signing.old-*`.

#### If the key files are gone

If `image-signing.pub` is also lost, or the whole directory `~/.config/scuro`, Scuro cannot know which key
was yours. Run `scuro image replace-key`. It lists the keys that this host trusts, with the file and the
image names of each key. Your key is usually in `local-<user>.pub`. Then run the command with its ID:

```sh
scuro image replace-key -old KEY-ID
```

If you already made a new key with `scuro image keygen`, this command uses that key.

- Do not replace the key of [another builder](#trust-another-builder). This host would then refuse
  their next images. The command shows a warning when your key directory has no copy of the key.
- Scuro does not replace `scuro-release.pub`, the key of the Scuro releases.

#### Other hosts

Other hosts still trust the old key. On each of them, install the new public key in
`/etc/scuro/image-keys/` and delete the old one. Then copy the images again with `scuro image pull`.

#### Older vault backups

A vault backup from before the replacement can contain an image build that the old key signed. Make new
backups after you replace the key. To restore an older backup:

1. Put the old public key in `/etc/scuro/image-keys/` again, with a
   [`scope` line](#limit-a-key-to-some-image-names) for the name of that image.
2. Restore the backup.
3. Run `scuro image replace-key -old KEY-ID` with the ID of the old key. It signs the restored build
   with your current key. The host then no longer trusts the old key.

The kernel signing keys are a different key pair. This command does not change them.

### Trust another builder

To trust another builder, check their public key through a channel you trust, then put
their `.pub` file in `/etc/scuro/image-keys/` as root, with a new file name. To stop trusting a
key, delete each file there that has it, and keep the directory. Images that this key signed
then no longer start. This also works for the Scuro release key, `scuro-release.pub`:
an upgrade does not put it back.

### Limit a key to some image names

The host accepts any image name from a key without a scope. To limit a publisher to some
names, add a `scope` line below the first line of their public key file. Do not change the
first line. In this example, the values in angle brackets are the two public keys in Base64.

```text
scuro-image-pubkey-v2 <Ed25519-base64> <ML-DSA-65-base64>
scope acme-* tools
```

Each entry is an exact name or a prefix ending in `*`. An image or volume signed by that key
under any other name is refused when signing, when starting and in `scuro attest`, and the
message shows the names that the key is trusted for. Scuro refuses a scope of only `*`. If a key
file has a line that Scuro does not know, no VM starts until you correct the file. With separate
scopes, one publisher also cannot use up the release numbers of another publisher.
Add `usage volume` to trust the key only for signed data volumes. `scuro gpu setup` uses this
together with `scope nvidia-*` for the NVIDIA driver volumes.

### Sign an image

`scuro build` signs every image it makes. To sign an image again on purpose:

```sh
scuro image sign NAME...        # or: scuro image sign -all
```

This command uses your private key as your user, and gives the signed manifest to the root helper.
The root helper never gets your key. It installs the manifest only if the signature is valid and the
manifest matches the installed files. Sign only images that you built yourself, because the host
trusts an image with your signature.

Each image directory holds `manifest.json` (with the kernel hash and release number) and
`manifest.sig`, an Ed25519 signature and an ML-DSA-65 signature for the image name and the manifest. Both
signatures must be from the same trusted publisher. So nobody can change a manifest, or use it for an
image with another name.
To sign a build again with another key and keep its manifest and release number, use
`scuro image sign -key image-signing.key -name NAME -dir DIR -preserve-manifest`. The host must trust
the new public key before you install this build.

### Pin an exact image in a policy

A policy can name the exact manifest it expects: `image.digests` holds `sha256:` followed by
the SHA-256 of the manifest (`sha256sum /var/lib/scuro/images/NAME/manifest.json`).
Each change of the manifest, also a new release number, gives a new digest. For an imported
disk, use the SHA-256 of the initial raw disk template after conversion.

### Rollback protection

A signature shows who made an image. But the signature of an old build also stays valid.
Somebody who can write to the images directory could replace the current image with an older
build that has a known fault. Rollback protection prevents this:

- Every manifest has a release number covered by the signature. `scuro build` and
  `scuro image sign` pick the next one for you.
- The host remembers the newest release it has used of each image and never lets that number
  go down. The [builder VM](#build-with-the-isolated-builder-vm) does not change it.
- The host refuses to start an older release, and `scuro image ls` lists it as not usable.

To use an older build, sign it again with `scuro image sign NAME`. This gives
it a new, higher release. Images signed before release numbers existed show `none` and are
protected after you sign or build them again.

Turning protection off is always labeled insecure:

| Where | Setting | Effect |
|---|---|---|
| One VM | `"rollback_protection": "off_insecure"` under `image` | That VM may start an older build |
| One VM | `"rollback_protection": "required"` under `image` | The VM refuses an older build even if the host has protection off |
| Whole host | `scuro-helper -insecure-allow-image-rollback` | Older builds start, unless a VM requires protection |

The host records a newer release only when QEMU can run with it. If the VM then does
not start because of a QEMU error, correct the error and start the same release
again. The host refuses the older releases from this moment.

### Common errors

| Message | What to do |
|---|---|
| `image X is not signed` | `scuro image sign X` |
| `signature by key ... does not verify against any trusted key` | Run the installer again, or sign the image again with a trusted key |
| `image X is release N, older than release M already used on this host` | Build it again with `scuro build X`, or sign the older build again if you want to use it |
| `image X has no release number, and the policy requires rollback protection` | `scuro image sign X` |
| `kernel does not match the signed manifest` | The kernel file changed after signing. Build the image again |
| `no trusted image keys in /etc/scuro/image-keys` | Run the installer again |

## Keep images up to date

A VM is made of four separate things: its policy, its read-only data volumes, its image and
its kernel. Change only the one that is necessary. [When to rebuild](when-to-rebuild.md)
lists the usual changes and the part to change for each. In short:

- New packages, a new workload or newer guest security updates: rebuild the image
  (`scuro build NAME`, with a later `snapshot` for package updates).
- A new kernel release: `scuro kernel install -dry-run cpu BUNDLE.tar`, install the signed release, then rebuild the images that should use it
  ([kernels](kernel.md)).
- To use the same image with different rules, limits, or resources, edit the policy.

A running VM keeps its old image until it is restarted. An encrypted vault opens only with the image
that it was set up with, so it does not open with a new build. Make a backup, then run
`scuro vault upgrade` (see [storage](storage.md)).

## Move an image to another host

A host that can run images but cannot build them (for example a fresh WSL2 distribution) can
fetch one from a host that can:

```sh
scuro image pull USER@HOST IMAGE
```

`IMAGE` defaults to `debian`. This streams the signed image over SSH, checks the signature,
the signer's permitted names and the kernel hash, then installs it atomically. It does not
start a VM, and it does not move policies, secrets, TPM state or vaults. Imported disks
cannot be pulled.

Before you pull:

- Both hosts need a current Scuro install, and SSH must already work with a key or agent.
  Add the source's host key to your known hosts. Scuro rejects unknown or changed keys
  and password prompts are off.
- The destination must **already trust the image's signer**. Install the builder's public key
  as described under [Keys](#keys). `scuro image pull` leaves trusted keys unchanged.
- The image name must not exist on the destination, and the release must be newer than any
  release the destination has used under that name.
- Allow room for one image in your temporary directory and another in `/var/lib/scuro/images`.

Run the command as your normal user. The command uses `sudo` for the final installation. If something is
interrupted, nothing is installed. If Scuro installed the image but could not record its release,
the message says so. Then run `scuro image ls` before you try again. To test the image, start a VM
with it and read its log.

## See and clean up images

```sh
scuro image check NAME       # verify one image; exit nonzero on refusal or absence
scuro image ls               # every image, its release, size and whether it can start
scuro image rm NAME...       # delete images (asks first; -y skips the question)
scuro image prune -dry-run   # list the images that cannot start
scuro image prune            # delete images that cannot start (asks first)
scuro image recover          # delete files of an interrupted copy or start (root)
scuro image reconcile NAME   # record the release after an interrupted update (root)
```

A script that reviews an image and deletes it later can give the digest of the reviewed build:
`scuro image rm -manifest DIGEST NAME` refuses when another build has the name now.
`scuro image ls -json` gives the digest as `manifest`.

If an encrypted vault on the host needs the build that `scuro image rm` deletes, a private
copy of it stays, so the vault can still open. The command says so.

`scuro image ls` shows a note when images were built with an older kernel than the one you
have now.

`recover` deletes the temporary directories of an interrupted copy or VM start, but only if
nothing uses them. For each one, it shows **removed**, **active** (in use) or **retained**
with a reason. It never changes installed images, trusted keys, release numbers, vaults or
TPM state, and it keeps the files that a vault needs to open. Add `-y` to skip the question
and `-json` for scripts.

`reconcile` is for an update that stopped after the new image was installed but before its
release number was recorded. It checks the signature and the owner of the image again and
records the release. It never lowers a release number.

### Verify the publisher and update an existing copy

On the builder, run `scuro image check -export-key pi.pub pi-demo`.
This writes the public key to a **new** file that is valid only for this image name. Compare the
key ID that the command prints with the ID that you got from the publisher. The checksum of the
file is a different value. Copy the file over SSH, check it, and install it as described under
[Trust another builder](#trust-another-builder). `scuro image check` does not change which keys a
host trusts.

On the receiving host, stop the VMs that use the image. Make a backup of their
vaults with `-with-image`. Then preview the update:

```sh
scuro image update -dry-run USER@HOST pi-demo
```

Check the release and the publisher in the preview. When they are what you
expect, install the update and verify it:

```sh
scuro image update USER@HOST pi-demo &&
scuro image check pi-demo
```

Each command copies the complete image, so without the preview you copy it only
once. The update itself also shows the changes and asks. Use `-y` only in a script.
The same trusted publisher must have signed the installed image and the new one, and
the new one must have a higher release number. Scuro keeps the old build for vaults
that still need it. A normal start then uses only the new build. If the update is
interrupted, see `image reconcile` above.

If a policy has `image.digests`, add the digest of the new build. For each VM with an
encrypted vault, run `scuro vault upgrade NAME`, review the changes, then run
`scuro start NAME`. The image update does not change a vault by itself. If a start
fails, see [vault recovery](storage.md#upgrade-a-vault-for-a-new-image-or-settings)
before you try again.
